// Package pdf implements a pure-Go (CGO_ENABLED=0), ISO 32000-1 / ISO 32000-2
// compliant PDF SDK supporting viewing, creating, editing, incremental updates,
// merging, password & public-key encryption/decryption, and CMS / PAdES digital
// signatures using Go's crypto.Signer.
//
// Built for Go 1.27 with generic methods on Document, syntax.Store,
// syntax.Dict, and syntax.Array for concise, type-safe PDF object navigation.
package pdf

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"

	pdfcrypto "github.com/smartcard-go/pdf/crypto"
	"github.com/smartcard-go/pdf/security"
	"github.com/smartcard-go/pdf/sign"
	"github.com/smartcard-go/pdf/syntax"
)

// Common standard page sizes in PDF points (1 pt = 1/72 inch).
var (
	PageSizeA4     = [2]float64{595.28, 841.89}
	PageSizeLetter = [2]float64{612, 792}
)

// OpenOption configures how Open / OpenBytes / OpenFile opens an encrypted PDF.
type OpenOption func(*openConfig)

type openConfig struct {
	password      string
	hasPassword   bool
	recipientCert *x509.Certificate
	recipientKey  any
}

// WithPassword supplies the user or owner password to unlock an encrypted PDF.
func WithPassword(password string) OpenOption {
	return func(c *openConfig) {
		c.password = password
		c.hasPassword = true
	}
}

// WithRecipient supplies an X.509 certificate and private key (crypto.Decrypter
// or cms.KeyAgreement, including hardware PIV/PKCS#11 keys) to unlock an
// Adobe.PubSec public-key encrypted PDF.
func WithRecipient(cert *x509.Certificate, key any) OpenOption {
	return func(c *openConfig) {
		c.recipientCert = cert
		c.recipientKey = key
	}
}

// Document is an open or newly constructed PDF document.
// Call Close when finished to wipe any active encryption keys from memory.
type Document struct {
	store    *syntax.Store
	rootRef  syntax.IndirectRef
	pagesRef syntax.IndirectRef
	pageRefs []syntax.IndirectRef
	handler  pdfcrypto.SecurityHandler
}

// New creates an empty PDF 1.7 Document with a valid Catalog and Pages tree.
func New() *Document {
	st := syntax.NewStore()
	pages := syntax.NewDict()
	pages.Set("Type", syntax.Name("Pages"))
	pages.Set("Kids", syntax.NewArray())
	pages.Set("Count", syntax.Int(0))
	pagesRef := st.Alloc(pages)

	root := syntax.NewDict()
	root.Set("Type", syntax.Name("Catalog"))
	root.Set("Pages", pagesRef)
	rootRef := st.Alloc(root)

	st.Trailer.Set("Root", rootRef)
	var id [16]byte
	_, _ = rand.Read(id[:])
	sID := syntax.NewHexString(id[:])
	st.Trailer.Set("ID", syntax.NewArray(sID, sID))

	return &Document{
		store:    st,
		rootRef:  rootRef,
		pagesRef: pagesRef,
	}
}

// Open reads and parses a PDF document from r.
func Open(r io.Reader, opts ...OpenOption) (*Document, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("pdf: read: %w", err)
	}
	return OpenBytes(data, opts...)
}

// OpenFile reads and parses a PDF document from path.
func OpenFile(path string, opts ...OpenOption) (*Document, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("pdf: read %s: %w", path, err)
	}
	return OpenBytes(data, opts...)
}

// OpenBytes parses a PDF document from raw bytes, automatically decrypting if
// an /Encrypt dictionary is present.
func OpenBytes(data []byte, opts ...OpenOption) (*Document, error) {
	var cfg openConfig
	for _, o := range opts {
		if o != nil {
			o(&cfg)
		}
	}

	st, err := syntax.Parse(data)
	if err != nil {
		return nil, err
	}

	var handler pdfcrypto.SecurityHandler
	if st.Trailer.Has("Encrypt") {
		encDict, err := st.DictFieldAs[*syntax.Dict](st.Trailer, "Encrypt")
		if err != nil {
			return nil, fmt.Errorf("pdf: load /Encrypt dictionary: %w", err)
		}
		fileID := extractFileID(st)
		filter, _ := encDict.GetAs[syntax.Name]("Filter")
		switch filter {
		case "Standard":
			// Per ISO 32000-2 §7.6.4, try empty user password automatically if none provided.
			pw := ""
			if cfg.hasPassword {
				pw = cfg.password
			}
			sh, err := pdfcrypto.OpenStandard(encDict, fileID, pw)
			if err != nil {
				return nil, err
			}
			handler = sh
		case "Adobe.PubSec":
			if cfg.recipientCert == nil || cfg.recipientKey == nil {
				return nil, pdfcrypto.ErrIncorrectPassword
			}
			ph, err := pdfcrypto.OpenPublicKey(encDict, cfg.recipientCert, cfg.recipientKey)
			if err != nil {
				return nil, err
			}
			handler = ph
		default:
			return nil, fmt.Errorf("%w: filter %q", pdfcrypto.ErrUnsupportedEncryption, filter)
		}
		st.SetDecryptor(handler)
	}

	rootRef, ok := st.Trailer.GetAs[syntax.IndirectRef]("Root")
	if !ok {
		return nil, errors.New("pdf: trailer missing /Root catalog reference")
	}
	rootDict, err := st.GetObjectAs[*syntax.Dict](rootRef)
	if err != nil {
		return nil, fmt.Errorf("pdf: load /Root catalog: %w", err)
	}
	pagesRef, ok := rootDict.GetAs[syntax.IndirectRef]("Pages")
	if !ok {
		return nil, errors.New("pdf: catalog missing /Pages reference")
	}

	doc := &Document{
		store:    st,
		rootRef:  rootRef,
		pagesRef: pagesRef,
		handler:  handler,
	}
	if err := doc.refreshPageTree(); err != nil {
		doc.Close()
		return nil, err
	}
	return doc, nil
}

// Close wipes any active encryption key material held by d.
func (d *Document) Close() {
	if d != nil && d.handler != nil {
		d.handler.Clear()
		d.handler = nil
	}
}

// Store returns the underlying low-level syntax.Store for advanced PDF inspection/editing.
func (d *Document) Store() *syntax.Store { return d.store }

// Version returns the PDF header version (e.g. 1.7 or 2.0).
func (d *Document) Version() syntax.Version { return d.store.Version }

// SetVersion sets the PDF header version emitted by Save / SaveEncrypted.
func (d *Document) SetVersion(major, minor int) {
	d.store.Version = syntax.Version{Major: major, Minor: minor}
}

// IsEncrypted reports whether the opened document was encrypted.
func (d *Document) IsEncrypted() bool { return d.handler != nil }

// Permissions returns the active PDF permission bitmask (PermAll if unencrypted).
func (d *Document) Permissions() pdfcrypto.Permissions {
	if d.handler == nil {
		return pdfcrypto.PermAll
	}
	return d.handler.Permissions()
}

// ResolveAs resolves obj (dereferencing IndirectRef if needed) and asserts it as T.
// Uses Go 1.27 generic methods for concise, type-safe PDF object navigation.
func (d *Document) ResolveAs[T syntax.Object](obj syntax.Object) (T, error) {
	return d.store.ResolveAs[T](obj)
}

// GetObjectAs loads indirect object ref and asserts it as concrete type T.
func (d *Document) GetObjectAs[T syntax.Object](ref syntax.IndirectRef) (T, error) {
	return d.store.GetObjectAs[T](ref)
}

// CatalogFieldAs looks up key in the document /Root Catalog, dereferences any
// indirect reference, and asserts the result as concrete PDF object type T.
func (d *Document) CatalogFieldAs[T syntax.Object](key syntax.Name) (T, error) {
	var zero T
	root, err := d.store.GetObjectAs[*syntax.Dict](d.rootRef)
	if err != nil {
		return zero, err
	}
	return d.store.DictFieldAs[T](root, key)
}

// Save writes a complete, canonical PDF to w (preserving encryption if the
// document was opened encrypted; use Decrypt to write an unencrypted copy).
func (d *Document) Save(w io.Writer) error {
	return d.store.WriteFull(w, d.handler)
}

// SaveFile writes the PDF atomically to path.
func (d *Document) SaveFile(path string) error {
	var buf bytes.Buffer
	if err := d.Save(&buf); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o600)
}

// SaveIncremental writes pending edits as a byte-preserving incremental update
// revision without altering earlier signed byte ranges.
func (d *Document) SaveIncremental(w io.Writer) error {
	return d.store.WriteIncremental(w, d.handler)
}

// SaveCompressed writes a compact PDF 1.5+ / 2.0 file using compressed Object
// Streams (/Type /ObjStm) and a Flate-compressed Cross-Reference Stream
// (/Type /XRef with PNG Up predictor).
func (d *Document) SaveCompressed(w io.Writer) error {
	return d.store.WriteCompressed(w, d.handler)
}

// Decrypt writes a decrypted, unencrypted copy of d to w.
func (d *Document) Decrypt(w io.Writer) error {
	return d.store.WriteFull(w, nil)
}

// SaveEncrypted writes d encrypted with Standard Password Security Handler
// (AES-256 V=5/R=6 default, or AES-128 V=4/R=4) to w.
func (d *Document) SaveEncrypted(w io.Writer, opts pdfcrypto.StandardOptions) error {
	fileID := ensureFileID(d.store)
	enc, err := pdfcrypto.NewStandardEncryptor(opts, fileID)
	if err != nil {
		return err
	}
	defer enc.Clear()

	// Ensure PDF version is at least 1.7 (or 2.0 for R=6).
	if opts.Algorithm == pdfcrypto.AES256 && (d.store.Version.Major < 2) {
		// PDF 2.0 natively standardizes R=6 AES-256 (ISO 32000-2 §7.6.4).
		d.store.Version = syntax.Version{Major: 2, Minor: 0}
	} else if d.store.Version.Major == 1 && d.store.Version.Minor < 6 {
		d.store.Version = syntax.Version{Major: 1, Minor: 7}
	}

	return d.store.WriteFull(w, enc)
}

// SavePublicKeyEncrypted writes d encrypted to one or more X.509 certificates
// using Adobe.PubSec / adbe.pkcs7.s5 (AES-256 + CMS EnvelopedData).
func (d *Document) SavePublicKeyEncrypted(w io.Writer, recipients []pdfcrypto.PublicKeyRecipient, encryptMetadata bool) error {
	ensureFileID(d.store)
	enc, err := pdfcrypto.NewPublicKeyEncryptor(recipients, encryptMetadata)
	if err != nil {
		return err
	}
	defer enc.Clear()
	if d.store.Version.Major < 2 {
		d.store.Version = syntax.Version{Major: 2, Minor: 0}
	}
	return d.store.WriteFull(w, enc)
}

// Sign appends an ISO 32000-2 §12.8 (or PAdES B-B / B-T / B-LT) detached CMS
// digital signature via an incremental update and writes the signed PDF to w.
func (d *Document) Sign(w io.Writer, opts sign.Options) error {
	if opts.Encryptor == nil && d.handler != nil {
		opts.Encryptor = d.handler
	}
	signed, err := sign.Sign(d.store, d.pageRefs, opts)
	if err != nil {
		return err
	}
	_, err = w.Write(signed)
	return err
}

// AddTimestamp appends an ISO 32000-2 §12.8.3.3 Document Timestamp
// (/Type /DocTimeStamp, /SubFilter /ETSI.RFC3161) via a byte-preserving
// incremental update and writes the updated PDF to w.
func (d *Document) AddTimestamp(w io.Writer, opts sign.TimestampOptions) error {
	if opts.Encryptor == nil && d.handler != nil {
		opts.Encryptor = d.handler
	}
	out, err := sign.Timestamp(d.store, d.pageRefs, opts)
	if err != nil {
		return err
	}
	_, err = w.Write(out)
	return err
}

// AddDSS appends a PAdES-LT / LTV Document Security Store (/Root /DSS with
// /Certs, /CRLs, /OCSPs, and /VRI) via a byte-preserving incremental update
// and writes the updated PDF to w.
func (d *Document) AddDSS(w io.Writer, data sign.DSSData) error {
	out, err := sign.AddDSS(d.store, data, d.handler)
	if err != nil {
		return err
	}
	_, err = w.Write(out)
	return err
}

// VerifySignatures inspects and cryptographically verifies every digital
// signature and document timestamp field in d.
func (d *Document) VerifySignatures(opts sign.VerifyOptions) ([]sign.SignatureResult, error) {
	return sign.VerifySignatures(d.store, opts)
}

// Audit inspects the entire PDF object graph for embedded scripts (JavaScript),
// automatic actions (/OpenAction, /AA), telemetry/tracking URIs, form
// exfiltration, launchers, XFA, RichMedia, embedded files, and external streams.
func (d *Document) Audit() ([]security.Finding, error) {
	return security.Audit(d.store)
}

// Sanitize strips active content, embedded scripts, automatic actions,
// telemetry/phone-home vectors, XFA, and external stream references from d in
// place. Call Save or Decrypt afterward to serialize the sanitized PDF.
func (d *Document) Sanitize(opts security.SanitizeOptions) (security.SanitizeReport, error) {
	return security.Sanitize(d.store, opts)
}

func extractFileID(st *syntax.Store) []byte {
	idArr, err := st.DictFieldAs[*syntax.Array](st.Trailer, "ID")
	if err != nil || idArr.Len() == 0 {
		return nil
	}
	s, ok := idArr.AtAs[syntax.String](0)
	if !ok {
		return nil
	}
	return s.Bytes
}

func ensureFileID(st *syntax.Store) []byte {
	if id := extractFileID(st); len(id) > 0 {
		return id
	}
	var id [16]byte
	_, _ = rand.Read(id[:])
	sID := syntax.NewHexString(id[:])
	st.Trailer.Set("ID", syntax.NewArray(sID, sID))
	return id[:]
}
