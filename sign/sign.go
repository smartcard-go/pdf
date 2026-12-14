// Package sign implements ISO 32000-2 §12.8 and PAdES (ETSI EN 319 142)
// detached CMS digital signatures over PDF files using Go's crypto.Signer and
// smartcard-go/cms. Any crypto.Signer works seamlessly — software RSA/ECDSA/
// Ed25519 keys, smartcard-go/piv (*piv.Signer), or smartcard-go/pkcs11/client.
package sign

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/cms/tsa"
	"github.com/smartcard-go/pdf/security"
	"github.com/smartcard-go/pdf/syntax"
)

// ErrActiveContent is returned by Sign when Options.RejectActiveContent is true
// and the PDF contains embedded scripts, auto-actions, XFA, or telemetry vectors.
var ErrActiveContent = errors.New("pdf/sign: document contains active content or telemetry vectors")

const (
	// DefaultSignatureSpace is the default reserved DER byte size for /Contents (8 KiB).
	DefaultSignatureSpace = 8192

	// DefaultTimestampedSignatureSpace is used when an RFC 3161 signature
	// timestamp token is embedded (16 KiB).
	DefaultTimestampedSignatureSpace = 16384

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
	// Context bounds outbound RFC 3161 TSA requests (defaults to context.Background()).
	Context context.Context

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

	// RFC 3161 Signature Timestamping (PAdES B-T):
	// TSAURL points to an HTTP(S) RFC 3161 Time-Stamping Authority.
	TSAURL string
	// TimestampFunc overrides TSAURL with a custom callback returning a DER
	// RFC 3161 TimeStampToken over data (useful for custom/offline TSAs or tests).
	TimestampFunc func(ctx context.Context, data []byte) ([]byte, error)
	// TSARoots optionally validates the TSA signing chain before embedding.
	TSARoots *x509.CertPool
	// HTTPClient optionally overrides the HTTP client used for TSAURL requests.
	HTTPClient *http.Client

	// LTV optionally appends a PAdES-LT Document Security Store (/DSS + /VRI)
	// incremental update immediately after signing.
	LTV *DSSData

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
	// When Rect has non-zero area (or Appearance is non-nil), a visible
	// signature appearance Form XObject (/AP << /N ... >>) is automatically generated.
	Rect [4]float64
	// Appearance customizes the visible signature stamp. Setting Appearance with
	// a zero Rect automatically defaults Rect to [36 36 276 106].
	Appearance *AppearanceOptions

	// SignatureSpace overrides DefaultSignatureSpace (in DER bytes).
	SignatureSpace int

	// RejectActiveContent refuses to sign if security.Audit finds scripts,
	// automatic actions (/OpenAction, /AA), XFA, launchers, or telemetry vectors
	// (mitigating "what-you-see-is-not-what-you-sign" attacks).
	RejectActiveContent bool

	// Encryptor is optional: pass the active syntax.Encryptor if signing an encrypted PDF.
	Encryptor syntax.Encryptor
}

// TimestampOptions configures an ISO 32000-2 §12.8.3.3 Document Timestamp
// (/Type /DocTimeStamp, /SubFilter /ETSI.RFC3161).
type TimestampOptions struct {
	Context        context.Context
	TSAURL         string
	TimestampFunc  func(ctx context.Context, data []byte) ([]byte, error)
	TSARoots       *x509.CertPool
	HTTPClient     *http.Client
	Hash           crypto.Hash
	FieldName      string
	SignatureSpace int
	Encryptor      syntax.Encryptor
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

	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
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
	acroForm, acroFormRef, fields, err := loadOrCreateAcroForm(store, rootCopy)
	if err != nil {
		return nil, err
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

	wantTimestamp := opts.TimestampFunc != nil || opts.TSAURL != ""
	sigSpace := opts.SignatureSpace
	if sigSpace <= 0 {
		if wantTimestamp {
			sigSpace = DefaultTimestampedSignatureSpace
		} else {
			sigSpace = DefaultSignatureSpace
		}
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

	rect := opts.Rect
	if opts.Appearance != nil && rect == [4]float64{} {
		rect = [4]float64{36, 36, 276, 106}
	}
	visible := rect[2] != rect[0] && rect[3] != rect[1]

	// Build widget annotation / signature form field.
	widget := syntax.NewDict()
	widget.Set("Type", syntax.Name("Annot"))
	widget.Set("Subtype", syntax.Name("Widget"))
	widget.Set("FT", syntax.Name("Sig"))
	widget.Set("T", syntax.EncodeTextString(fieldName))
	widget.Set("V", sigObjRef)
	widget.Set("F", syntax.Int(132)) // Print (4) | Locked (128)
	widget.Set("Rect", syntax.NewArray(
		syntax.Real(rect[0]),
		syntax.Real(rect[1]),
		syntax.Real(rect[2]),
		syntax.Real(rect[3]),
	))

	if visible {
		apRef, err := buildSignatureAppearance(store, rect, name, opts.Reason, opts.Location, sigTime, opts.Appearance)
		if err != nil {
			return nil, err
		}
		apDict := syntax.NewDict()
		apDict.Set("N", apRef)
		widget.Set("AP", apDict)
	}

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
		if err := attachWidgetToPage(store, *targetPageRef, widgetRef); err != nil {
			return nil, err
		}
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
	out, signedData, contentsOpen, err := prepareIncrementalSignature(store, sigSpace, opts.Encryptor)
	if err != nil {
		return nil, err
	}

	// Pass 2: Produce detached CMS SignedData (with optional RFC 3161 signature timestamp).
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

	cmsOpts := cms.SignOptions{
		Hash:         opts.Hash,
		PSS:          opts.PSS,
		Detached:     true,
		Certificates: certs,
		Attributes:   attrs,
	}
	if wantTimestamp {
		cmsOpts.UnsignedAttrsFunc = func(signature []byte) ([]cms.Attribute, error) {
			tokDER, err := obtainTimestampToken(ctx, signature, opts.Hash, opts.TSAURL, opts.TimestampFunc, opts.TSARoots, opts.HTTPClient)
			if err != nil {
				return nil, err
			}
			attr, err := tsa.SignatureTimestampAttribute(tokDER)
			if err != nil {
				return nil, err
			}
			return []cms.Attribute{attr}, nil
		}
	}

	cmsDER, err := cms.Sign(signedData, opts.Certificate, opts.Signer, cmsOpts)
	if err != nil {
		return nil, fmt.Errorf("pdf/sign: CMS sign: %w", err)
	}
	if err := patchContentsHex(out, contentsOpen, sigSpace, cmsDER); err != nil {
		return nil, err
	}

	// Optional PAdES-LT: append /DSS + /VRI incremental update right after signing.
	if opts.LTV != nil {
		ltv := *opts.LTV
		if len(ltv.VRI) == 0 && (len(ltv.Certs) > 0 || len(ltv.CRLs) > 0 || len(ltv.OCSPs) > 0) {
			ltv.VRI = map[string]VRIEntry{
				VRIKey(cmsDER): {
					Certs: ltv.Certs,
					CRLs:  ltv.CRLs,
					OCSPs: ltv.OCSPs,
					TU:    sigTime,
				},
			}
		}
		signedStore, err := syntax.Parse(out)
		if err != nil {
			return nil, fmt.Errorf("pdf/sign: re-parse signed PDF for LTV /DSS: %w", err)
		}
		return AddDSS(signedStore, ltv, opts.Encryptor)
	}

	return out, nil
}

// Timestamp appends an ISO 32000-2 §12.8.3.3 Document Timestamp
// (/Type /DocTimeStamp, /Filter /Adobe.PPKLite, /SubFilter /ETSI.RFC3161) via a
// byte-preserving incremental update.
func Timestamp(store *syntax.Store, pageRefs []syntax.IndirectRef, opts TimestampOptions) ([]byte, error) {
	if store == nil {
		return nil, errors.New("pdf/sign: nil store")
	}
	if opts.TimestampFunc == nil && opts.TSAURL == "" {
		return nil, errors.New("pdf/sign: TSAURL or TimestampFunc is required")
	}
	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}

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

	acroForm, acroFormRef, fields, err := loadOrCreateAcroForm(store, rootCopy)
	if err != nil {
		return nil, err
	}

	fieldName := opts.FieldName
	if fieldName == "" {
		fieldName = fmt.Sprintf("DocTimeStamp%d", fields.Len()+1)
	}
	sigSpace := opts.SignatureSpace
	if sigSpace <= 0 {
		sigSpace = DefaultTimestampedSignatureSpace
	}

	tsDict := syntax.NewDict()
	tsDict.Set("Type", syntax.Name("DocTimeStamp"))
	tsDict.Set("Filter", syntax.Name("Adobe.PPKLite"))
	tsDict.Set("SubFilter", syntax.Name("ETSI.RFC3161"))
	tsDict.Set("ByteRange", syntax.Raw(byteRangePlaceholder))
	tsDict.Set("Contents", syntax.NewHexString(make([]byte, sigSpace)))
	tsObjRef := store.Alloc(tsDict)

	widget := syntax.NewDict()
	widget.Set("Type", syntax.Name("Annot"))
	widget.Set("Subtype", syntax.Name("Widget"))
	widget.Set("FT", syntax.Name("Sig"))
	widget.Set("T", syntax.EncodeTextString(fieldName))
	widget.Set("V", tsObjRef)
	widget.Set("F", syntax.Int(132))
	widget.Set("Rect", syntax.NewArray(syntax.Int(0), syntax.Int(0), syntax.Int(0), syntax.Int(0)))
	if len(pageRefs) > 0 {
		widget.Set("P", pageRefs[0])
	}
	widgetRef := store.Alloc(widget)
	if len(pageRefs) > 0 {
		if err := attachWidgetToPage(store, pageRefs[0], widgetRef); err != nil {
			return nil, err
		}
	}

	fields.Append(widgetRef)
	acroForm.Set("Fields", fields)
	acroForm.Set("SigFlags", syntax.Int(3))
	if acroFormRef != nil {
		store.Set(acroFormRef.Num, acroForm)
		rootCopy.Set("AcroForm", *acroFormRef)
	} else {
		afRef := store.Alloc(acroForm)
		rootCopy.Set("AcroForm", afRef)
	}
	store.Set(rootRef.Num, rootCopy)

	out, signedData, contentsOpen, err := prepareIncrementalSignature(store, sigSpace, opts.Encryptor)
	if err != nil {
		return nil, err
	}

	tokDER, err := obtainTimestampToken(ctx, signedData, opts.Hash, opts.TSAURL, opts.TimestampFunc, opts.TSARoots, opts.HTTPClient)
	if err != nil {
		return nil, fmt.Errorf("pdf/sign: document timestamp: %w", err)
	}
	if err := patchContentsHex(out, contentsOpen, sigSpace, tokDER); err != nil {
		return nil, err
	}
	return out, nil
}

func obtainTimestampToken(
	ctx context.Context,
	data []byte,
	h crypto.Hash,
	tsaURL string,
	tsFunc func(context.Context, []byte) ([]byte, error),
	roots *x509.CertPool,
	httpClient *http.Client,
) ([]byte, error) {
	if tsFunc != nil {
		tokDER, err := tsFunc(ctx, data)
		if err != nil {
			return nil, err
		}
		if _, err := tsa.VerifyToken(tokDER, data, tsa.VerifyOptions{Roots: roots}); err != nil {
			return nil, fmt.Errorf("verify TSA token: %w", err)
		}
		return tokDER, nil
	}
	tok, err := tsa.Request(ctx, tsaURL, data, tsa.RequestOptions{
		Hash:       h,
		HTTPClient: httpClient,
		Roots:      roots,
	})
	if err != nil {
		return nil, err
	}
	return tok.Raw, nil
}

func loadOrCreateAcroForm(store *syntax.Store, rootCopy *syntax.Dict) (*syntax.Dict, *syntax.IndirectRef, *syntax.Array, error) {
	var acroForm *syntax.Dict
	var acroFormRef *syntax.IndirectRef
	if rawAF, hasAF := rootCopy.Get("AcroForm"); hasAF {
		if ref, isRef := rawAF.(syntax.IndirectRef); isRef {
			afObj, err := store.GetObjectAs[*syntax.Dict](ref)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("pdf/sign: load /AcroForm: %w", err)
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
	return acroForm, acroFormRef, fields, nil
}

func attachWidgetToPage(store *syntax.Store, pageRef, widgetRef syntax.IndirectRef) error {
	pageDict, err := store.GetObjectAs[*syntax.Dict](pageRef)
	if err != nil {
		return fmt.Errorf("pdf/sign: load page %d: %w", pageRef.Num, err)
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
	store.Set(pageRef.Num, pageCopy)
	return nil
}

func prepareIncrementalSignature(store *syntax.Store, sigSpace int, enc syntax.Encryptor) (out []byte, signedData []byte, contentsOpen int, err error) {
	prevLen := len(store.Raw)
	var outBuf bytes.Buffer
	if err := store.WriteIncremental(&outBuf, enc); err != nil {
		return nil, nil, 0, fmt.Errorf("pdf/sign: write incremental revision: %w", err)
	}
	out = outBuf.Bytes()

	tail := out[prevLen:]
	brRel := bytes.Index(tail, []byte(byteRangePlaceholder))
	if brRel < 0 {
		return nil, nil, 0, errors.New("pdf/sign: internal error: ByteRange placeholder not found")
	}
	brPos := prevLen + brRel

	contentsNeedle := append([]byte("/Contents <"), bytes.Repeat([]byte("0"), sigSpace*2)...)
	contentsNeedle = append(contentsNeedle, '>')
	cRel := bytes.Index(tail, contentsNeedle)
	if cRel < 0 {
		return nil, nil, 0, errors.New("pdf/sign: internal error: Contents placeholder not found")
	}
	contentsOpen = prevLen + cRel + len("/Contents ")
	contentsClose := contentsOpen + 1 + sigSpace*2

	off2 := contentsClose + 1
	len2 := len(out) - off2
	brFormatted := fmt.Sprintf("[0 %d %d %d]", contentsOpen, off2, len2)
	if len(brFormatted) > len(byteRangePlaceholder) {
		return nil, nil, 0, fmt.Errorf("pdf/sign: ByteRange %q exceeds placeholder width", brFormatted)
	}
	brPadded := brFormatted[:len(brFormatted)-1] +
		string(bytes.Repeat([]byte(" "), len(byteRangePlaceholder)-len(brFormatted))) + "]"
	copy(out[brPos:brPos+len(byteRangePlaceholder)], brPadded)

	signedData = make([]byte, contentsOpen+len2)
	copy(signedData[:contentsOpen], out[:contentsOpen])
	copy(signedData[contentsOpen:], out[off2:])
	return out, signedData, contentsOpen, nil
}

func patchContentsHex(out []byte, contentsOpen, sigSpace int, der []byte) error {
	if len(der) > sigSpace {
		return fmt.Errorf("pdf/sign: CMS payload (%d bytes) exceeds SignatureSpace (%d bytes); increase SignatureSpace", len(der), sigSpace)
	}
	hexSig := make([]byte, hex.EncodedLen(len(der)))
	hex.Encode(hexSig, der)
	for i := range hexSig {
		if hexSig[i] >= 'a' && hexSig[i] <= 'f' {
			hexSig[i] -= 'a' - 'A'
		}
	}
	copy(out[contentsOpen+1:contentsOpen+1+len(hexSig)], hexSig)
	return nil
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
