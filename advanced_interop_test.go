package pdf_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/smartcard-go/cms"
	"github.com/smartcard-go/cms/tsa"
	"github.com/smartcard-go/pdf"
	pdfcrypto "github.com/smartcard-go/pdf/crypto"
	"github.com/smartcard-go/pdf/sign"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

func startLocalTSA(t *testing.T) (url string, tsaCAPool *x509.CertPool, tsaCACert *x509.Certificate, tsaCert *x509.Certificate, closeFn func()) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "PDF Test TSA Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	tsaCACert, err = x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	tsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ekuVal, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 8}})
	if err != nil {
		t.Fatal(err)
	}
	tsaTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(101),
		Subject:               pkix.Name{CommonName: "PDF Test RFC3161 TSA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		ExtraExtensions: []pkix.Extension{{
			Id:       asn1.ObjectIdentifier{2, 5, 29, 37},
			Critical: true,
			Value:    ekuVal,
		}},
	}
	tsaDER, err := x509.CreateCertificate(rand.Reader, tsaTmpl, tsaCACert, tsaKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	tsaCert, err = x509.ParseCertificate(tsaDER)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqDER, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		respDER, err := tsa.Issue(reqDER, tsaCert, tsaKey, tsa.IssueOptions{
			Chain: []*x509.Certificate{tsaCACert},
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", tsa.ContentTypeReply)
		_, _ = w.Write(respDER)
	}))

	pool := x509.NewCertPool()
	pool.AddCert(tsaCACert)
	return srv.URL, pool, tsaCACert, tsaCert, srv.Close
}

func makeSampleImages(t *testing.T) (jpegBytes, pngAlphaBytes []byte) {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 32, 32))
	for y := 0; y < 32; y++ {
		for x := 0; x < 32; x++ {
			alpha := uint8(255)
			if x < 8 && y < 8 {
				alpha = 128 // semi-transparent corner triggers /SMask
			}
			img.SetNRGBA(x, y, color.NRGBA{R: uint8(x * 8), G: uint8(y * 8), B: 180, A: alpha})
		}
	}
	var jb bytes.Buffer
	if err := jpeg.Encode(&jb, img, &jpeg.Options{Quality: 85}); err != nil {
		t.Fatal(err)
	}
	var pb bytes.Buffer
	if err := png.Encode(&pb, img); err != nil {
		t.Fatal(err)
	}
	return jb.Bytes(), pb.Bytes()
}

func TestPAdES_T_LT_AndDocTimeStampInterop(t *testing.T) {
	bundle := makeTestCerts(t)
	tsaURL, tsaRoots, tsaCA, tsaCert, closeTSA := startLocalTSA(t)
	defer closeTSA()
	_, pngStamp := makeSampleImages(t)

	// Generate a real signed X.509 CRL from the test CA for PAdES-LT /DSS.
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now().UTC().Add(-time.Minute),
		NextUpdate: time.Now().UTC().Add(24 * time.Hour),
	}, bundle.caCert, bundle.caKey)
	if err != nil {
		t.Fatalf("CreateRevocationList: %v", err)
	}

	raw := makeSamplePDF(t)
	doc, err := pdf.OpenBytes(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer doc.Close()

	ltv := &sign.DSSData{
		CRLs: [][]byte{crlDER},
	}
	ltv.AddCertificates(bundle.rsaCert, bundle.caCert, tsaCert, tsaCA)

	var padesLTBuf bytes.Buffer
	if err := doc.Sign(&padesLTBuf, sign.Options{
		Certificate: bundle.rsaCert,
		Chain:       []*x509.Certificate{bundle.caCert},
		Signer:      bundle.rsaKey,
		PAdES:       true,
		TSAURL:      tsaURL,
		TSARoots:    tsaRoots,
		LTV:         ltv,
		Reason:      "Approved with PAdES-LT & RFC 3161 TSA",
		Location:    "Stockholm, SE",
		Rect:        [4]float64{40, 40, 280, 115},
		Appearance: &sign.AppearanceOptions{
			Image: pngStamp,
		},
	}); err != nil {
		t.Fatalf("PAdES-LT Sign failed: %v", err)
	}

	// Now append an ISO 32000-2 §12.8.3.3 Document Timestamp (/ETSI.RFC3161).
	docLT, err := pdf.OpenBytes(padesLTBuf.Bytes())
	if err != nil {
		t.Fatalf("OpenBytes PAdES-LT: %v", err)
	}
	defer docLT.Close()

	var finalBuf bytes.Buffer
	if err := docLT.AddTimestamp(&finalBuf, sign.TimestampOptions{
		TSAURL:   tsaURL,
		TSARoots: tsaRoots,
	}); err != nil {
		t.Fatalf("AddTimestamp (DocTimeStamp) failed: %v", err)
	}

	finalDoc, err := pdf.OpenBytes(finalBuf.Bytes())
	if err != nil {
		t.Fatalf("OpenBytes final PAdES-LT+DocTimeStamp: %v", err)
	}
	defer finalDoc.Close()

	results, err := finalDoc.VerifySignatures(sign.VerifyOptions{
		Roots:    bundle.caPool,
		TSARoots: tsaRoots,
	})
	if err != nil {
		t.Fatalf("VerifySignatures: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected 2 signature entries (PAdES-LT + DocTimeStamp), got %d", len(results))
	}

	sig1 := results[0]
	if !sig1.Valid || !sig1.ChainVerified || sig1.Err != nil {
		t.Fatalf("sig1 failed: valid=%v chain=%v err=%v", sig1.Valid, sig1.ChainVerified, sig1.Err)
	}
	if !sig1.TimestampValid || sig1.Timestamp.IsZero() || sig1.TSACert == nil {
		t.Fatalf("sig1 missing valid RFC 3161 signature timestamp: valid=%v err=%v", sig1.TimestampValid, sig1.TimestampErr)
	}
	if !sig1.DSS.Present || !sig1.DSS.VRIMatched || sig1.DSS.CRLCount < 1 || sig1.DSS.CertCount < 4 {
		t.Fatalf("sig1 DSS metadata incomplete: %+v", sig1.DSS)
	}

	dts := results[1]
	if !dts.IsDocTimestamp || dts.SubFilter != "ETSI.RFC3161" {
		t.Fatalf("expected DocTimeStamp ETSI.RFC3161, got %+v", dts)
	}
	if !dts.Valid || !dts.ChainVerified || !dts.TimestampValid || !dts.CoversWholeDocument {
		t.Fatalf("DocTimeStamp failed: valid=%v chain=%v ts=%v whole=%v err=%v",
			dts.Valid, dts.ChainVerified, dts.TimestampValid, dts.CoversWholeDocument, dts.Err)
	}

	// Cross-validate against qpdf (full PAdES-LT + DocTimeStamp) and Poppler pdfsig (PAdES-LT).
	tmp := t.TempDir()
	ltPath := filepath.Join(tmp, "pades-lt.pdf")
	if err := os.WriteFile(ltPath, padesLTBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	pdfPath := filepath.Join(tmp, "pades-lt-dts.pdf")
	if err := os.WriteFile(pdfPath, finalBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if qpdfBin, err := exec.LookPath("qpdf"); err == nil {
		if out, err := exec.Command(qpdfBin, "--check", pdfPath).CombinedOutput(); err != nil {
			t.Fatalf("qpdf --check failed on PAdES-LT+DocTimeStamp PDF: %v\n%s", err, out)
		}
	}
	if pdfsigBin, err := exec.LookPath("pdfsig"); err == nil {
		out, err := exec.Command(pdfsigBin, "-nocert", ltPath).CombinedOutput()
		if err != nil {
			t.Fatalf("pdfsig -nocert failed on PAdES-LT PDF: %v\n%s", err, out)
		}
		text := string(out)
		if !strings.Contains(text, "Signature is Valid.") {
			t.Fatalf("pdfsig did not report valid signature:\n%s", text)
		}
	}
}

type pivTestDecrypterAdapter struct {
	ctx context.Context
	dec *piv.Decrypter
}

func (a *pivTestDecrypterAdapter) Public() any { return a.dec.Public() }
func (a *pivTestDecrypterAdapter) ECDH(remote *ecdh.PublicKey) ([]byte, error) {
	return a.dec.ECDH(a.ctx, remote)
}

var _ cms.KeyAgreement = (*pivTestDecrypterAdapter)(nil)

func TestHardwarePIVSignAndPubSecDecrypt(t *testing.T) {
	bundle := makeTestCerts(t)
	ctx := context.Background()

	card := pivtest.NewCard()
	card.SetPIN("123456", 3)
	card.SetKey(piv.SlotSignature, bundle.ecKey)
	card.SetCertificate(piv.SlotSignature, bundle.ecCert)
	card.SetKey(piv.SlotKeyManagement, bundle.rsaKey)
	card.SetCertificate(piv.SlotKeyManagement, bundle.rsaCert)

	pinPrompt := func(context.Context, piv.Reference) ([]byte, error) {
		return []byte("123456"), nil
	}

	// 1. Hardware PIV slot 9C signing (ECDSA P-256) + Poppler pdfsig validation.
	pivSigner, err := piv.NewSigner(ctx, card, piv.SlotSignature, nil, piv.WithPIN(pinPrompt))
	if err != nil {
		t.Fatalf("piv.NewSigner: %v", err)
	}
	defer func() { _ = pivSigner.Close() }()

	doc, err := pdf.OpenBytes(makeSamplePDF(t))
	if err != nil {
		t.Fatal(err)
	}
	defer doc.Close()

	var signedBuf bytes.Buffer
	if err := doc.Sign(&signedBuf, sign.Options{
		Certificate: bundle.ecCert,
		Chain:       []*x509.Certificate{bundle.caCert},
		Signer:      pivSigner,
		PAdES:       true,
		Reason:      "Signed on virtual PIV card slot 9C",
	}); err != nil {
		t.Fatalf("Sign with *piv.Signer failed: %v", err)
	}

	signedDoc, err := pdf.OpenBytes(signedBuf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	defer signedDoc.Close()

	results, err := signedDoc.VerifySignatures(sign.VerifyOptions{Roots: bundle.caPool})
	if err != nil || len(results) != 1 || !results[0].Valid || !results[0].ChainVerified {
		t.Fatalf("PIV signed PDF verification failed: results=%+v err=%v", results, err)
	}

	if pdfsigBin, err := exec.LookPath("pdfsig"); err == nil {
		p := filepath.Join(t.TempDir(), "piv-signed.pdf")
		if err := os.WriteFile(p, signedBuf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(pdfsigBin, "-nocert", p).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "Signature is Valid.") {
			t.Fatalf("pdfsig failed on PIV-signed PDF: %v\n%s", err, out)
		}
	}

	// 2. Adobe.PubSec public-key encryption to PIV slot 9D RSA cert + decrypt with *piv.Decrypter.
	var encBuf bytes.Buffer
	if err := doc.SavePublicKeyEncrypted(&encBuf, []pdfcrypto.PublicKeyRecipient{
		{Certificate: bundle.rsaCert},
	}, true); err != nil {
		t.Fatalf("SavePublicKeyEncrypted: %v", err)
	}

	pivDec, err := piv.NewDecrypter(ctx, card, piv.SlotKeyManagement, nil, piv.WithPIN(pinPrompt))
	if err != nil {
		t.Fatalf("piv.NewDecrypter: %v", err)
	}
	defer func() { _ = pivDec.Close() }()

	decDoc, err := pdf.OpenBytes(encBuf.Bytes(), pdf.WithRecipient(bundle.rsaCert, pivDec))
	if err != nil {
		t.Fatalf("OpenBytes with *piv.Decrypter failed: %v", err)
	}
	defer decDoc.Close()
	txt, err := decDoc.ExtractText()
	if err != nil || !strings.Contains(txt, "Hello from smartcard-go/pdf page one!") {
		t.Fatalf("decrypted PIV PubSec text mismatch: %q (err=%v)", txt, err)
	}

	// 3. Adobe.PubSec ECDH encryption to PIV slot 9D ECC P-256 cert + decrypt via pivTestDecrypterAdapter.
	card.SetKey(piv.SlotKeyManagement, bundle.ecKey)
	card.SetCertificate(piv.SlotKeyManagement, bundle.ecCert)
	pivECDec, err := piv.NewDecrypter(ctx, card, piv.SlotKeyManagement, nil, piv.WithPIN(pinPrompt))
	if err != nil {
		t.Fatalf("piv.NewDecrypter(EC): %v", err)
	}
	defer func() { _ = pivECDec.Close() }()

	var encECBuf bytes.Buffer
	if err := doc.SavePublicKeyEncrypted(&encECBuf, []pdfcrypto.PublicKeyRecipient{
		{Certificate: bundle.ecCert},
	}, true); err != nil {
		t.Fatalf("SavePublicKeyEncrypted(EC): %v", err)
	}
	decECDoc, err := pdf.OpenBytes(encECBuf.Bytes(), pdf.WithRecipient(bundle.ecCert, &pivTestDecrypterAdapter{ctx: ctx, dec: pivECDec}))
	if err != nil {
		t.Fatalf("OpenBytes(EC) with PIV ECDH failed: %v", err)
	}
	defer decECDoc.Close()
	if txt, err := decECDoc.ExtractText(); err != nil || !strings.Contains(txt, "Hello from smartcard-go/pdf page one!") {
		t.Fatalf("decrypted PIV ECDH PubSec text mismatch: %q (err=%v)", txt, err)
	}
}

func TestImagesWatermarkWinAnsiFormsOutlinesAndCompressed(t *testing.T) {
	jpegBytes, pngBytes := makeSampleImages(t)

	doc := pdf.New()
	defer doc.Close()
	if err := doc.SetMetadata(pdf.Metadata{
		Title:  "Göteborg — ÅÄÖ Report",
		Author: "smartcard-go",
	}); err != nil {
		t.Fatal(err)
	}

	p1, err := doc.AddPage(pdf.PageSizeA4[0], pdf.PageSizeA4[1])
	if err != nil {
		t.Fatal(err)
	}
	if err := p1.DrawText(16, 72, 760, "Göteborg ÅÄÖ åäö €100 — Öresund"); err != nil {
		t.Fatal(err)
	}
	if err := p1.DrawImage(jpegBytes, 72, 620, 96, 96); err != nil {
		t.Fatalf("DrawImage JPEG: %v", err)
	}
	if err := p1.DrawImage(pngBytes, 200, 620, 96, 96); err != nil {
		t.Fatalf("DrawImage PNG+Alpha: %v", err)
	}

	p2, err := doc.AddPage(pdf.PageSizeA4[0], pdf.PageSizeA4[1])
	if err != nil {
		t.Fatal(err)
	}
	if err := p2.DrawText(14, 72, 760, "Chapter Two: Forms & Outlines"); err != nil {
		t.Fatal(err)
	}

	// Add AcroForm fields, inspect, fill, and flatten.
	if err := doc.AddTextField(1, "customer.name", [4]float64{72, 680, 300, 705}, ""); err != nil {
		t.Fatalf("AddTextField: %v", err)
	}
	if err := doc.AddCheckbox(1, "customer.agree", [4]float64{72, 645, 88, 661}, false); err != nil {
		t.Fatalf("AddCheckbox: %v", err)
	}
	if err := doc.FillForm(map[string]string{
		"customer.name":  "Åsa Lindström",
		"customer.agree": "true",
	}); err != nil {
		t.Fatalf("FillForm: %v", err)
	}

	fields, err := doc.FormFields()
	if err != nil || len(fields) != 2 {
		t.Fatalf("FormFields = %+v (err=%v)", fields, err)
	}
	if fields[0].Value != "Åsa Lindström" || !fields[1].Checked {
		t.Fatalf("unexpected filled values: %+v", fields)
	}

	if err := doc.FlattenForm(); err != nil {
		t.Fatalf("FlattenForm: %v", err)
	}
	if after, _ := doc.FormFields(); len(after) != 0 {
		t.Fatalf("expected 0 interactive fields after FlattenForm, got %d", len(after))
	}

	// Add translucent watermark & nested Outlines.
	if err := doc.AddWatermark("CONFIDENTIAL", pdf.WatermarkOptions{Opacity: 0.2}); err != nil {
		t.Fatalf("AddWatermark: %v", err)
	}
	if err := doc.SetOutlines([]pdf.OutlineItem{
		{
			Title:     "Chapter 1: Göteborg",
			PageIndex: 0,
			Children: []pdf.OutlineItem{
				{Title: "Section 1.1: Images", PageIndex: 0},
			},
		},
		{Title: "Chapter 2: Forms", PageIndex: 1},
	}); err != nil {
		t.Fatalf("SetOutlines: %v", err)
	}

	// Save using PDF 1.5+/2.0 compressed Object Streams (/ObjStm) + Cross-Reference Stream (/XRef).
	var compact bytes.Buffer
	if err := doc.SaveCompressed(&compact); err != nil {
		t.Fatalf("SaveCompressed: %v", err)
	}

	reopened, err := pdf.OpenBytes(compact.Bytes())
	if err != nil {
		t.Fatalf("OpenBytes compressed PDF: %v", err)
	}
	defer reopened.Close()

	txt, err := reopened.ExtractText()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(txt, "Göteborg ÅÄÖ åäö €100 — Öresund") {
		t.Fatalf("WinAnsi text round-trip mismatch: %q", txt)
	}

	outlines, err := reopened.Outlines()
	if err != nil || len(outlines) != 2 || len(outlines[0].Children) != 1 || outlines[1].PageIndex != 1 {
		t.Fatalf("Outlines round-trip mismatch: %+v (err=%v)", outlines, err)
	}

	// Cross-validate compressed PDF with qpdf --check, pdfinfo, and pdftotext!
	pdfPath := filepath.Join(t.TempDir(), "rich-compressed.pdf")
	if err := os.WriteFile(pdfPath, compact.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if qpdfBin, err := exec.LookPath("qpdf"); err == nil {
		if out, err := exec.Command(qpdfBin, "--check", pdfPath).CombinedOutput(); err != nil {
			t.Fatalf("qpdf --check failed on rich compressed PDF: %v\n%s", err, out)
		}
	}
	if pdftotextBin, err := exec.LookPath("pdftotext"); err == nil {
		out, err := exec.Command(pdftotextBin, pdfPath, "-").CombinedOutput()
		if err != nil {
			t.Fatalf("pdftotext failed: %v\n%s", err, out)
		}
		if !strings.Contains(string(out), "Göteborg ÅÄÖ åäö") {
			t.Fatalf("pdftotext did not decode WinAnsi Swedish characters:\n%s", out)
		}
		if !strings.Contains(string(out), "Åsa Lindström") {
			t.Fatalf("pdftotext did not find flattened form value:\n%s", out)
		}
		compactText := strings.Join(strings.Fields(string(out)), "")
		if !strings.Contains(compactText, "CONFIDENTIAL") {
			t.Fatalf("pdftotext did not find watermark text:\n%s", out)
		}
	}
}
