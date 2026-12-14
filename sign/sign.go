// Package sign implements ISO 32000-2 §12.8 and PAdES (ETSI EN 319 142)
// detached CMS digital signatures over PDF files using Go's crypto.Signer and
// smartcard-go/cms. Any crypto.Signer works seamlessly — software RSA/ECDSA/
// Ed25519 keys, smartcard-go/piv (*piv.Signer), or smartcard-go/pkcs11/client.
package sign

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/pdf/security"
	"github.com/smartcard-go/pdf/syntax"
)

// ErrActiveContent is returned by Sign when Options.RejectActiveContent is true
// and the PDF contains embedded scripts, auto-actions, XFA, or telemetry vectors.
var ErrActiveContent = errors.New("pdf/sign: document contains active content or telemetry vectors")

const (
	// DefaultSignatureSpace is the default reserved DER byte size for /Contents (8 KiB).
	DefaultSignatureSpace = 8192

	byteRangePlaceholder = "[0 0000000000 0000000000 0000000000]"
)

var (
	// oidSigningTime is PKCS#9 signingTime (1.2.840.113549.1.9.5).
	oidSigningTime = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
	// oidSigningCertV2 is RFC 5035 id-aa-signingCertificateV2 (1.2.840.113549.1.9.16.2.47).
	oidSigningCertV2 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
)

// Options configures PDF digital signing.
type Options struct {
	// Certificate is the signer's X.509 leaf certificate (required).
	Certificate *x509.Certificate
	// Chain holds optional intermediate / root certificates to embed alongside Certificate.
	Chain []*x509.Certificate
	// Signer is the private key (software or hardware crypto.Signer, required).
	Signer crypto.Signer
	// Hash is the digest algorithm (defaults to crypto.SHA256; Ed25519 uses SHA-512).
	Hash crypto.Hash
	// PSS uses RSASSA-PSS instead of PKCS #1 v1.5 for RSA keys.
	PSS bool
	// PAdES selects /SubFilter /ETSI.CAdES.detached with RFC 5035 ESSCertIDv2
	// instead of /adbe.pkcs7.detached.
	PAdES bool

	// Optional signature metadata fields.
	FieldName   string
	Name        string
	Reason      string
	Location    string
	ContactInfo string
	SigningTime time.Time // defaults to time.Now().UTC()

	// DocMDP optionally certifies the document (1 = no changes allowed,
	// 2 = form fill & signing allowed, 3 = annotations, form fill & signing).
	DocMDP int

	// PageIndex is the 0-based page to attach the signature widget annotation to (default 0).
	PageIndex int
	// Rect is the annotation rectangle [llx lly urx ury] (default [0 0 0 0] invisible).
	Rect [4]float64

	// SignatureSpace overrides DefaultSignatureSpace (in DER bytes).
	SignatureSpace int

	// RejectActiveContent refuses to sign if security.Audit finds scripts,
	// automatic actions (/OpenAction, /AA), XFA, launchers, or telemetry vectors
	// (mitigating "what-you-see-is-not-what-you-sign" attacks).
	RejectActiveContent bool

	// Encryptor is optional: pass the active syntax.Encryptor if signing an encrypted PDF.
	Encryptor syntax.Encryptor
}

// Sign appends a byte-preserving incremental update containing a cryptographic
// digital signature to store, returning the signed PDF bytes.
func Sign(store *syntax.Store, pageRefs []syntax.IndirectRef, opts Options) ([]byte, error) {
	if store == nil {
		return nil, errors.New("pdf/sign: nil store")
	}
	if opts.Certificate == nil {
		return nil, errors.New("pdf/sign: Certificate is required")
	}
	if opts.Signer == nil {
		return nil, errors.New("pdf/sign: Signer is required")
	}
	if opts.DocMDP < 0 || opts.DocMDP > 3 {
		return nil, fmt.Errorf("pdf/sign: DocMDP must be 0..3, got %d", opts.DocMDP)
	}
	if opts.RejectActiveContent {
		findings, err := security.Audit(store)
		if err != nil {
			return nil, fmt.Errorf("pdf/sign: audit before signing: %w", err)
		}
		if security.HasActiveContent(findings) {
			return nil, fmt.Errorf("%w: %s (and %d total finding(s))", ErrActiveContent, findings[0].String(), len(findings))
		}
	}

	// Ensure we have serialized base bytes for an incremental update.
	if len(store.Raw) == 0 {
		var base bytes.Buffer
		if err := store.WriteFull(&base, opts.Encryptor); err != nil {
			return nil, fmt.Errorf("pdf/sign: serialize base PDF: %w", err)
		}
		parsed, err := syntax.Parse(base.Bytes())
		if err != nil {
			return nil, fmt.Errorf("pdf/sign: re-parse base PDF: %w", err)
		}
		store = parsed
	}

	rootRef, ok := store.Trailer.GetAs[syntax.IndirectRef]("Root")
	if !ok {
		return nil, errors.New("pdf/sign: trailer missing /Root catalog reference")
	}
	rootDict, err := store.GetObjectAs[*syntax.Dict](rootRef)
	if err != nil {
		return nil, fmt.Errorf("pdf/sign: load catalog: %w", err)
	}
	rootCopy := rootDict.Clone().(*syntax.Dict)

	// Load or create /AcroForm dictionary.
	var acroForm *syntax.Dict
	var acroFormRef *syntax.IndirectRef
	if rawAF, hasAF := rootCopy.Get("AcroForm"); hasAF {
		if ref, isRef := rawAF.(syntax.IndirectRef); isRef {
			afObj, err := store.GetObjectAs[*syntax.Dict](ref)
			if err != nil {
				return nil, fmt.Errorf("pdf/sign: load /AcroForm: %w", err)
			}
			acroForm = afObj.Clone().(*syntax.Dict)
			r := ref
			acroFormRef = &r
		} else if d, isDict := rawAF.(*syntax.Dict); isDict {
			acroForm = d.Clone().(*syntax.Dict)
		}
	}
	if acroForm == nil {
		acroForm = syntax.NewDict()
	}

	var fields *syntax.Array
	if rawFields, ok := acroForm.Get("Fields"); ok {
		resolved, err := store.ResolveAs[*syntax.Array](rawFields)
		if err == nil {
			fields = resolved.Clone().(*syntax.Array)
		}
	}
	if fields == nil {
		fields = syntax.NewArray()
	}

	// Pick unique signature field name.
	fieldName := opts.FieldName
	if fieldName == "" {
		fieldName = fmt.Sprintf("Signature%d", fields.Len()+1)
	}

	sigTime := opts.SigningTime
	if sigTime.IsZero() {
		sigTime = time.Now().UTC()
	}
	sigSpace := opts.SignatureSpace
	if sigSpace <= 0 {
		sigSpace = DefaultSignatureSpace
	}

	subFilter := syntax.Name("adbe.pkcs7.detached")
	if opts.PAdES {
		subFilter = syntax.Name("ETSI.CAdES.detached")
	}

	// Build signature dictionary with fixed-width /ByteRange and /Contents placeholders.
	sigDict := syntax.NewDict()
	sigDict.Set("Type", syntax.Name("Sig"))
	sigDict.Set("Filter", syntax.Name("Adobe.PPKLite"))
	sigDict.Set("SubFilter", subFilter)
	sigDict.Set("ByteRange", syntax.Raw(byteRangePlaceholder))
	sigDict.Set("Contents", syntax.NewHexString(make([]byte, sigSpace)))
	sigDict.Set("M", syntax.NewLiteralString([]byte(FormatPDFDate(sigTime))))

	name := opts.Name
	if name == "" {
		name = opts.Certificate.Subject.CommonName
	}
	if name != "" {
		sigDict.Set("Name", syntax.EncodeTextString(name))
	}
	if opts.Reason != "" {
		sigDict.Set("Reason", syntax.EncodeTextString(opts.Reason))
	}
	if opts.Location != "" {
		sigDict.Set("Location", syntax.EncodeTextString(opts.Location))
	}
	if opts.ContactInfo != "" {
		sigDict.Set("ContactInfo", syntax.EncodeTextString(opts.ContactInfo))
	}
	if opts.DocMDP > 0 {
		tp := syntax.NewDict()
		tp.Set("Type", syntax.Name("TransformParams"))
		tp.Set("V", syntax.Name("1.2"))
		tp.Set("P", syntax.Int(opts.DocMDP))

		sigRef := syntax.NewDict()
		sigRef.Set("Type", syntax.Name("SigRef"))
		sigRef.Set("TransformMethod", syntax.Name("DocMDP"))
		sigRef.Set("TransformParams", tp)

		sigDict.Set("Reference", syntax.NewArray(sigRef))
	}

	sigObjRef := store.Alloc(sigDict)

	// Build widget annotation / signature form field.
	widget := syntax.NewDict()
	widget.Set("Type", syntax.Name("Annot"))
	widget.Set("Subtype", syntax.Name("Widget"))
	widget.Set("FT", syntax.Name("Sig"))
	widget.Set("T", syntax.EncodeTextString(fieldName))
	widget.Set("V", sigObjRef)
	widget.Set("F", syntax.Int(132)) // Print (4) | Locked (128)
	widget.Set("Rect", syntax.NewArray(
		syntax.Real(opts.Rect[0]),
		syntax.Real(opts.Rect[1]),
		syntax.Real(opts.Rect[2]),
		syntax.Real(opts.Rect[3]),
	))

	var targetPageRef *syntax.IndirectRef
	if len(pageRefs) > 0 {
		idx := opts.PageIndex
		if idx < 0 || idx >= len(pageRefs) {
			return nil, fmt.Errorf("pdf/sign: PageIndex %d out of range [0..%d)", idx, len(pageRefs))
		}
		r := pageRefs[idx]
		targetPageRef = &r
		widget.Set("P", r)
	}

	widgetRef := store.Alloc(widget)

	// Attach widget to target page's /Annots array.
	if targetPageRef != nil {
		pageDict, err := store.GetObjectAs[*syntax.Dict](*targetPageRef)
		if err != nil {
			return nil, fmt.Errorf("pdf/sign: load page %d: %w", opts.PageIndex, err)
		}
		pageCopy := pageDict.Clone().(*syntax.Dict)
		var annots *syntax.Array
		if rawAnnots, ok := pageCopy.Get("Annots"); ok {
			if resolved, err := store.ResolveAs[*syntax.Array](rawAnnots); err == nil {
				annots = resolved.Clone().(*syntax.Array)
			}
		}
		if annots == nil {
			annots = syntax.NewArray()
		}
		annots.Append(widgetRef)
		pageCopy.Set("Annots", annots)
		store.Set(targetPageRef.Num, pageCopy)
	}

	// Update /AcroForm and Catalog.
	fields.Append(widgetRef)
	acroForm.Set("Fields", fields)
	acroForm.Set("SigFlags", syntax.Int(3)) // SignaturesExist (1) | AppendOnly (2)

	if acroFormRef != nil {
		store.Set(acroFormRef.Num, acroForm)
		rootCopy.Set("AcroForm", *acroFormRef)
	} else {
		afRef := store.Alloc(acroForm)
		rootCopy.Set("AcroForm", afRef)
	}

	if opts.DocMDP > 0 {
		perms := syntax.NewDict()
		if existing, ok := rootCopy.Get("Perms"); ok {
			if pd, err := store.ResolveAs[*syntax.Dict](existing); err == nil {
				perms = pd.Clone().(*syntax.Dict)
			}
		}
		perms.Set("DocMDP", sigObjRef)
		rootCopy.Set("Perms", perms)
	}

	store.Set(rootRef.Num, rootCopy)

	// Pass 1: Write byte-preserving incremental update containing placeholders.
	prevLen := len(store.Raw)
	var outBuf bytes.Buffer
	if err := store.WriteIncremental(&outBuf, opts.Encryptor); err != nil {
		return nil, fmt.Errorf("pdf/sign: write incremental revision: %w", err)
	}
	out := outBuf.Bytes()

	// Locate /ByteRange placeholder and /Contents <0000...> inside the newly appended tail.
	tail := out[prevLen:]
	brRel := bytes.Index(tail, []byte(byteRangePlaceholder))
	if brRel < 0 {
		return nil, errors.New("pdf/sign: internal error: ByteRange placeholder not found")
	}
	brPos := prevLen + brRel

	contentsNeedle := append([]byte("/Contents <"), bytes.Repeat([]byte("0"), sigSpace*2)...)
	contentsNeedle = append(contentsNeedle, '>')
	cRel := bytes.Index(tail, contentsNeedle)
	if cRel < 0 {
		return nil, errors.New("pdf/sign: internal error: Contents placeholder not found")
	}
	contentsOpen := prevLen + cRel + len("/Contents ")
	contentsClose := contentsOpen + 1 + sigSpace*2 // index of '>'

	// Compute exact ByteRange: [0, contentsOpen, contentsClose+1, len(out)-(contentsClose+1)].
	off2 := contentsClose + 1
	len2 := len(out) - off2
	brFormatted := fmt.Sprintf("[0 %d %d %d]", contentsOpen, off2, len2)
	if len(brFormatted) > len(byteRangePlaceholder) {
		return nil, fmt.Errorf("pdf/sign: ByteRange %q exceeds placeholder width", brFormatted)
	}
	// Pad with trailing spaces before closing ']' so byte offsets remain identical.
	brPadded := brFormatted[:len(brFormatted)-1] +
		string(bytes.Repeat([]byte(" "), len(byteRangePlaceholder)-len(brFormatted))) + "]"
	copy(out[brPos:brPos+len(byteRangePlaceholder)], brPadded)

	// Pass 2: Assemble signed byte range and produce detached CMS SignedData.
	signedData := make([]byte, contentsOpen+len2)
	copy(signedData[:contentsOpen], out[:contentsOpen])
	copy(signedData[contentsOpen:], out[off2:])

	certs := make([]*x509.Certificate, 0, 1+len(opts.Chain))
	certs = append(certs, opts.Certificate)
	certs = append(certs, opts.Chain...)

	attrs := []cms.Attribute{
		{
			Type:   oidSigningTime,
			Values: []asn1.RawValue{marshalSigningTime(sigTime)},
		},
	}
	if opts.PAdES {
		scv2, err := marshalSigningCertV2(opts.Certificate)
		if err != nil {
			return nil, fmt.Errorf("pdf/sign: build ESSCertIDv2: %w", err)
		}
		attrs = append(attrs, cms.Attribute{
			Type:   oidSigningCertV2,
			Values: []asn1.RawValue{scv2},
		})
	}

	cmsDER, err := cms.Sign(signedData, opts.Certificate, opts.Signer, cms.SignOptions{
		Hash:         opts.Hash,
		PSS:          opts.PSS,
		Detached:     true,
		Certificates: certs,
		Attributes:   attrs,
	})
	if err != nil {
		return nil, fmt.Errorf("pdf/sign: CMS sign: %w", err)
	}
	if len(cmsDER) > sigSpace {
		return nil, fmt.Errorf("pdf/sign: CMS signature (%d bytes) exceeds SignatureSpace (%d bytes); increase Options.SignatureSpace", len(cmsDER), sigSpace)
	}

	hexSig := make([]byte, hex.EncodedLen(len(cmsDER)))
	hex.Encode(hexSig, cmsDER)
	for i := range hexSig {
		if hexSig[i] >= 'a' && hexSig[i] <= 'f' {
			hexSig[i] -= 'a' - 'A'
		}
	}
	copy(out[contentsOpen+1:contentsOpen+1+len(hexSig)], hexSig)

	return out, nil
}

// FormatPDFDate formats t as an ISO 32000-2 §7.9.4 PDF date string.
func FormatPDFDate(t time.Time) string {
	utc := t.UTC()
	return utc.Format("D:20060102150405Z00'00'")
}

func marshalSigningTime(t time.Time) asn1.RawValue {
	utc := t.UTC()
	var (
		b   []byte
		err error
	)
	if utc.Year() >= 1950 && utc.Year() <= 2049 {
		b, err = asn1.MarshalWithParams(utc, "utc")
	} else {
		b, err = asn1.MarshalWithParams(utc, "generalized")
	}
	if err != nil {
		return asn1.RawValue{}
	}
	return asn1.RawValue{FullBytes: b}
}

// marshalSigningCertV2 encodes RFC 5035 SigningCertificateV2 containing a single
// SHA-256 ESSCertIDv2 for cert (default hashAlgorithm SHA-256 omitted per RFC 5035 §4).
func marshalSigningCertV2(cert *x509.Certificate) (asn1.RawValue, error) {
	sum := sha256.Sum256(cert.Raw)
	type essCertIDv2 struct {
		CertHash []byte
	}
	type signingCertificateV2 struct {
		Certs []essCertIDv2
	}
	b, err := asn1.Marshal(signingCertificateV2{
		Certs: []essCertIDv2{{CertHash: sum[:]}},
	})
	if err != nil {
		return asn1.RawValue{}, err
	}
	return asn1.RawValue{FullBytes: b}, nil
}
