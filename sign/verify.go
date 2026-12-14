package sign

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"time"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/cms/tsa"
	"github.com/smartcard-go/pdf/syntax"
)

// VerifyOptions controls X.509 trust verification during VerifySignatures.
type VerifyOptions struct {
	// Roots is the optional X.509 trust anchor pool for document signers. If nil,
	// cryptographic integrity over the PDF ByteRange is verified without chain trust.
	Roots *x509.CertPool
	// TSARoots is the optional X.509 trust anchor pool for RFC 3161 TSA signers
	// (embedded signature timestamps and DocTimeStamp signatures). When nil and
	// Roots is set, TSA certificates are not chain-verified unless TSARoots is provided.
	TSARoots *x509.CertPool
	// Intermediates holds optional extra intermediate CA certificates.
	Intermediates *x509.CertPool
	// ExtraCerts supplies certificates if a CMS SignedData omitted its signer cert.
	ExtraCerts []*x509.Certificate
	// CurrentTime overrides time.Now() for certificate chain verification.
	CurrentTime time.Time
}

// SignatureResult describes one verified (or failed) digital signature or
// document timestamp in a PDF.
type SignatureResult struct {
	FieldName           string
	Filter              string
	SubFilter           string
	Name                string
	Reason              string
	Location            string
	ContactInfo         string
	Date                string
	ByteRange           [4]int64
	CoversWholeDocument bool
	IsDocTimestamp      bool
	Valid               bool
	ChainVerified       bool
	Signers             []*x509.Certificate

	// RFC 3161 timestamp information (from embedded id-aa-signatureTimeStampToken
	// or a /Type /DocTimeStamp /SubFilter /ETSI.RFC3161 signature).
	Timestamp      time.Time
	TimestampValid bool
	TSACert        *x509.Certificate
	TimestampErr   error

	// DSS summarizes PAdES-LT / LTV validation material from /Root /DSS.
	DSS DSSInfo

	Err error
}

// VerifySignatures finds and verifies every digital signature and document
// timestamp field in store.
func VerifySignatures(store *syntax.Store, opts VerifyOptions) ([]SignatureResult, error) {
	if store == nil || len(store.Raw) == 0 {
		return nil, errors.New("pdf/sign: store has no raw PDF bytes to verify")
	}
	rootRef, ok := store.Trailer.GetAs[syntax.IndirectRef]("Root")
	if !ok {
		return nil, errors.New("pdf/sign: trailer missing /Root")
	}
	rootDict, err := store.GetObjectAs[*syntax.Dict](rootRef)
	if err != nil {
		return nil, err
	}
	if !rootDict.Has("AcroForm") {
		return nil, nil
	}
	acroForm, err := store.DictFieldAs[*syntax.Dict](rootDict, "AcroForm")
	if err != nil {
		return nil, nil
	}
	if !acroForm.Has("Fields") {
		return nil, nil
	}
	fields, err := store.DictFieldAs[*syntax.Array](acroForm, "Fields")
	if err != nil {
		return nil, nil
	}

	var results []SignatureResult
	collectSigFields(store, fields, "", opts, &results)
	return results, nil
}

func collectSigFields(store *syntax.Store, fields *syntax.Array, prefix string, opts VerifyOptions, out *[]SignatureResult) {
	for i := 0; i < fields.Len(); i++ {
		fieldDict, err := store.ResolveAs[*syntax.Dict](fields.Items[i])
		if err != nil {
			continue
		}
		name := prefix
		if tStr, ok := fieldDict.GetAs[syntax.String]("T"); ok {
			part := tStr.Text()
			if name != "" {
				name += "." + part
			} else {
				name = part
			}
		}
		if kids, err := store.DictFieldAs[*syntax.Array](fieldDict, "Kids"); err == nil && kids.Len() > 0 {
			collectSigFields(store, kids, name, opts, out)
		}
		ft, _ := fieldDict.GetAs[syntax.Name]("FT")
		if ft != "Sig" || !fieldDict.Has("V") {
			continue
		}
		sigDict, err := store.DictFieldAs[*syntax.Dict](fieldDict, "V")
		if err != nil {
			*out = append(*out, SignatureResult{
				FieldName: name,
				Err:       fmt.Errorf("resolve /V signature dict: %w", err),
			})
			continue
		}
		*out = append(*out, verifyOneSignature(store, name, sigDict, opts))
	}
}

func verifyOneSignature(store *syntax.Store, fieldName string, sigDict *syntax.Dict, opts VerifyOptions) SignatureResult {
	raw := store.Raw
	res := SignatureResult{FieldName: fieldName}
	if f, ok := sigDict.GetAs[syntax.Name]("Filter"); ok {
		res.Filter = string(f)
	}
	if sf, ok := sigDict.GetAs[syntax.Name]("SubFilter"); ok {
		res.SubFilter = string(sf)
	}
	if typ, ok := sigDict.GetAs[syntax.Name]("Type"); ok && typ == "DocTimeStamp" {
		res.IsDocTimestamp = true
	}
	if res.SubFilter == "ETSI.RFC3161" {
		res.IsDocTimestamp = true
	}
	if s, ok := sigDict.GetAs[syntax.String]("Name"); ok {
		res.Name = s.Text()
	}
	if s, ok := sigDict.GetAs[syntax.String]("Reason"); ok {
		res.Reason = s.Text()
	}
	if s, ok := sigDict.GetAs[syntax.String]("Location"); ok {
		res.Location = s.Text()
	}
	if s, ok := sigDict.GetAs[syntax.String]("ContactInfo"); ok {
		res.ContactInfo = s.Text()
	}
	if s, ok := sigDict.GetAs[syntax.String]("M"); ok {
		res.Date = s.Text()
	}

	brArr, ok := sigDict.GetAs[*syntax.Array]("ByteRange")
	if !ok || brArr.Len() != 4 {
		res.Err = errors.New("pdf/sign: missing or malformed /ByteRange")
		return res
	}
	for i := 0; i < 4; i++ {
		v, ok := brArr.AtAs[syntax.Int](i)
		if !ok {
			res.Err = errors.New("pdf/sign: non-integer /ByteRange entry")
			return res
		}
		res.ByteRange[i] = int64(v)
	}
	a, b, c, d := res.ByteRange[0], res.ByteRange[1], res.ByteRange[2], res.ByteRange[3]
	if a != 0 || b <= 0 || c <= b || d <= 0 || c+d > int64(len(raw)) {
		res.Err = fmt.Errorf("pdf/sign: invalid /ByteRange [%d %d %d %d] for %d-byte PDF", a, b, c, d, len(raw))
		return res
	}

	// Verify the excluded gap [b:c] is strictly the hex /Contents token (<...>).
	gap := bytes.TrimSpace(raw[b:c])
	if len(gap) < 2 || gap[0] != '<' || gap[len(gap)-1] != '>' {
		res.Err = errors.New("pdf/sign: /ByteRange gap does not bound a hex /Contents string")
		return res
	}

	// Check whether this signature covers the entire document (ignoring trailing CR/LF).
	trailing := bytes.TrimSpace(raw[c+d:])
	res.CoversWholeDocument = len(trailing) == 0

	contentsStr, ok := sigDict.GetAs[syntax.String]("Contents")
	if !ok || len(contentsStr.Bytes) == 0 {
		res.Err = errors.New("pdf/sign: missing /Contents")
		return res
	}
	cmsDER, err := trimASN1Padding(contentsStr.Bytes)
	if err != nil {
		res.Err = fmt.Errorf("pdf/sign: malformed CMS DER in /Contents: %w", err)
		return res
	}

	res.DSS = InspectDSS(store, cmsDER)

	signedBytes := make([]byte, b+d)
	copy(signedBytes[:b], raw[a:a+b])
	copy(signedBytes[b:], raw[c:c+d])

	// Handle ISO 32000-2 §12.8.3.3 Document Timestamp (/SubFilter /ETSI.RFC3161).
	if res.IsDocTimestamp {
		tok, err := tsa.VerifyToken(cmsDER, signedBytes, tsa.VerifyOptions{
			Roots:         opts.TSARoots,
			Intermediates: opts.Intermediates,
			Certificates:  opts.ExtraCerts,
			CurrentTime:   opts.CurrentTime,
		})
		if err != nil {
			res.TimestampErr = err
			res.Err = fmt.Errorf("pdf/sign: verify document timestamp: %w", err)
			return res
		}
		res.Timestamp = tok.Info.GenTime
		res.TimestampValid = true
		res.TSACert = tok.SignerCert
		if tok.SignerCert != nil {
			res.Signers = []*x509.Certificate{tok.SignerCert}
			if res.Name == "" {
				res.Name = tok.SignerCert.Subject.CommonName
			}
		}
		res.Valid = true
		if opts.TSARoots != nil {
			res.ChainVerified = true
		}
		return res
	}

	sd, err := cms.Parse(cmsDER)
	if err != nil {
		res.Err = fmt.Errorf("pdf/sign: parse CMS SignedData: %w", err)
		return res
	}
	signers, err := sd.Verify(cms.VerifyOptions{
		Content:      signedBytes,
		Certificates: opts.ExtraCerts,
	})
	if err != nil {
		res.Err = fmt.Errorf("pdf/sign: verify CMS signature: %w", err)
		return res
	}

	// For PAdES (ETSI.CAdES.detached), verify ESSCertIDv2 matches signer certificate if present.
	if res.SubFilter == "ETSI.CAdES.detached" && len(signers) > 0 && len(sd.Signers) > 0 {
		if err := verifySigningCertV2(sd.Signers[0], signers[0]); err != nil {
			res.Err = err
			return res
		}
	}

	// Inspect and verify embedded RFC 3161 signature timestamp token (PAdES B-T).
	if len(sd.Signers) > 0 {
		if tsAttr, hasTS := sd.Signers[0].UnsignedAttribute(cms.OIDSignatureTimeStampToken); hasTS && len(tsAttr.Values) > 0 {
			tok, err := tsa.VerifyToken(tsAttr.Values[0].FullBytes, sd.Signers[0].Signature, tsa.VerifyOptions{
				Roots:         opts.TSARoots,
				Intermediates: opts.Intermediates,
				CurrentTime:   opts.CurrentTime,
			})
			if err != nil {
				res.TimestampErr = err
			} else {
				res.Timestamp = tok.Info.GenTime
				res.TimestampValid = true
				res.TSACert = tok.SignerCert
			}
		}
	}

	res.Signers = signers
	res.Valid = true

	if opts.Roots != nil && len(signers) > 0 {
		intermediates := x509.NewCertPool()
		for _, c := range sd.Certificates {
			intermediates.AddCert(c)
		}
		if opts.Intermediates != nil {
			intermediates = opts.Intermediates
		}
		verifyAt := opts.CurrentTime
		if verifyAt.IsZero() && res.TimestampValid && !res.Timestamp.IsZero() {
			verifyAt = res.Timestamp
		}
		vopts := x509.VerifyOptions{
			Roots:         opts.Roots,
			Intermediates: intermediates,
			CurrentTime:   verifyAt,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}
		if _, err := signers[0].Verify(vopts); err != nil {
			res.ChainVerified = false
			res.Err = fmt.Errorf("pdf/sign: X.509 chain verification failed: %w", err)
			return res
		}
		res.ChainVerified = true
	}

	return res
}

// trimASN1Padding slices der to the exact length of its outer ASN.1 TLV,
// stripping zero padding appended to fill /Contents.
func trimASN1Padding(der []byte) ([]byte, error) {
	if len(der) < 2 || der[0] != 0x30 {
		return nil, errors.New("expected DER SEQUENCE (0x30)")
	}
	var raw asn1.RawValue
	rest, err := asn1.Unmarshal(der, &raw)
	if err != nil {
		return nil, err
	}
	// Ensure any trailing bytes after the outer ASN.1 object are strictly zero padding.
	for _, b := range rest {
		if b != 0 {
			return nil, errors.New("non-zero trailing bytes after CMS SignedData")
		}
	}
	return raw.FullBytes, nil
}

func verifySigningCertV2(si *cms.SignerInfo, cert *x509.Certificate) error {
	a, ok := si.Attribute(oidSigningCertV2)
	if !ok || len(a.Values) == 0 {
		return errors.New("pdf/sign: PAdES signature missing signingCertificateV2 attribute")
	}
	var scv2 struct {
		Certs []struct {
			HashAlg  pkix.AlgorithmIdentifier `asn1:"optional"`
			CertHash []byte
		}
	}
	if _, err := asn1.Unmarshal(a.Values[0].FullBytes, &scv2); err != nil {
		return fmt.Errorf("pdf/sign: decode signingCertificateV2: %w", err)
	}
	if len(scv2.Certs) == 0 {
		return errors.New("pdf/sign: empty signingCertificateV2")
	}
	want := sha256.Sum256(cert.Raw)
	if !bytes.Equal(scv2.Certs[0].CertHash, want[:]) {
		return errors.New("pdf/sign: ESSCertIDv2 certificate hash mismatch")
	}
	return nil
}
