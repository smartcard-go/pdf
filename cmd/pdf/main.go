// Command pdf inspects, extracts text from, merges, encrypts, decrypts, signs,
// and verifies PDF documents using github.com/smartcard-go/pdf.
package main

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/clikit/sheet"

	"github.com/smartcard-go/pdf"
	pdfcrypto "github.com/smartcard-go/pdf/crypto"
	"github.com/smartcard-go/pdf/security"
	"github.com/smartcard-go/pdf/sign"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	out := os.Stdout
	errOut := os.Stderr

	root := &cobra.Command{
		Use:           "pdf",
		Short:         "inspect, edit, audit, sanitize, encrypt, decrypt, sign, and verify PDF documents",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(out)
	root.SetErr(errOut)

	root.AddCommand(
		cmdInfo(out),
		cmdText(out),
		cmdAudit(out),
		cmdSanitize(out),
		cmdEncrypt(out),
		cmdDecrypt(out),
		cmdSign(out),
		cmdTimestamp(out),
		cmdVerify(out),
		cmdForms(out),
		cmdFillForm(out),
		cmdOutlines(out),
		cmdWatermark(out),
		cmdCompress(out),
		cmdMerge(out),
		cmdExtractPages(out),
	)

	cobrax.AttachExamples(root, map[string]string{
		"info":          "pdf info document.pdf",
		"text":          "pdf text document.pdf",
		"audit":         "pdf audit untrusted.pdf",
		"sanitize":      "pdf sanitize untrusted.pdf clean.pdf",
		"encrypt":       "pdf encrypt input.pdf encrypted.pdf --user-password secret --algorithm aes256",
		"decrypt":       "pdf decrypt encrypted.pdf plain.pdf --piv --slot 9d",
		"sign":          "pdf sign input.pdf signed.pdf --piv --slot 9c --pades --tsa https://freetsa.org/tsr --visible",
		"timestamp":     "pdf timestamp signed.pdf timestamped.pdf --tsa https://freetsa.org/tsr",
		"verify":        "pdf verify signed.pdf --ca ca.pem --tsa-ca tsa-ca.pem",
		"forms":         "pdf forms form.pdf",
		"fill-form":     "pdf fill-form form.pdf filled.pdf name='Alice Example' agree=true --flatten",
		"outlines":      "pdf outlines book.pdf",
		"watermark":     "pdf watermark input.pdf draft.pdf CONFIDENTIAL --opacity 0.25",
		"compress":      "pdf compress input.pdf compact.pdf",
		"merge":         "pdf merge combined.pdf part1.pdf part2.pdf",
		"extract-pages": "pdf extract-pages input.pdf subset.pdf 1,3-4",
	})
	cobrax.ApplyNoFileCompletions(root)

	return cobrax.Main(root, args)
}

func cmdInfo(out io.Writer) *cobra.Command {
	var password string
	cmd := &cobra.Command{
		Use:               "info <file.pdf>",
		Short:             "display PDF version, page count, encryption status, metadata, and signatures",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(cobrax.CompleteFiles),
		RunE: func(_ *cobra.Command, args []string) error {
			var opts []pdf.OpenOption
			if password != "" {
				opts = append(opts, pdf.WithPassword(password))
			}
			doc, err := pdf.OpenFile(args[0], opts...)
			if err != nil {
				return err
			}
			defer doc.Close()

			meta, _ := doc.Metadata()
			sigs, _ := doc.VerifySignatures(sign.VerifyOptions{})

			s := sheet.New(out)
			s.Row("Version", doc.Version().String())
			s.Row("Pages", strconv.Itoa(doc.PageCount()))
			s.Row("Encrypted", fmt.Sprintf("%t", doc.IsEncrypted()))
			s.Row("Signatures", strconv.Itoa(len(sigs)))
			if meta.Title != "" {
				s.Row("Title", meta.Title)
			}
			if meta.Author != "" {
				s.Row("Author", meta.Author)
			}
			if meta.Subject != "" {
				s.Row("Subject", meta.Subject)
			}
			if meta.Creator != "" {
				s.Row("Creator", meta.Creator)
			}
			if meta.Producer != "" {
				s.Row("Producer", meta.Producer)
			}
			if !meta.CreationDate.IsZero() {
				s.Row("Created", meta.CreationDate.Format("2006-01-02 15:04:05 MST"))
			}
			if !meta.ModDate.IsZero() {
				s.Row("Modified", meta.ModDate.Format("2006-01-02 15:04:05 MST"))
			}
			return s.Flush()
		},
	}
	cmd.Flags().StringVar(&password, "password", "", "password to open an encrypted PDF")
	return cmd
}

func cmdText(out io.Writer) *cobra.Command {
	var (
		password string
		pageNum  int
	)
	cmd := &cobra.Command{
		Use:               "text <file.pdf>",
		Short:             "extract text from a PDF document",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(cobrax.CompleteFiles),
		RunE: func(_ *cobra.Command, args []string) error {
			var opts []pdf.OpenOption
			if password != "" {
				opts = append(opts, pdf.WithPassword(password))
			}
			doc, err := pdf.OpenFile(args[0], opts...)
			if err != nil {
				return err
			}
			defer doc.Close()

			var txt string
			if pageNum > 0 {
				p, err := doc.Page(pageNum - 1)
				if err != nil {
					return err
				}
				txt, err = p.ExtractText()
				if err != nil {
					return err
				}
			} else {
				txt, err = doc.ExtractText()
				if err != nil {
					return err
				}
			}
			_, err = fmt.Fprintln(out, txt)
			return err
		},
	}
	cmd.Flags().StringVar(&password, "password", "", "password to open an encrypted PDF")
	cmd.Flags().IntVar(&pageNum, "page", 0, "extract only 1-based page N (0 = all pages)")
	return cmd
}

func cmdEncrypt(out io.Writer) *cobra.Command {
	var (
		userPW      string
		ownerPW     string
		algName     string
		openPW      string
		recipCerts  []string
	)
	cmd := &cobra.Command{
		Use:               "encrypt <in.pdf> <out.pdf>",
		Short:             "encrypt a PDF with AES-256/AES-128 password or X.509 recipient certificates",
		Args:              cobra.ExactArgs(2),
		ValidArgsFunction: cobrax.CompleteArgs(cobrax.CompleteFiles, cobrax.CompleteFiles),
		RunE: func(_ *cobra.Command, args []string) error {
			var openOpts []pdf.OpenOption
			if openPW != "" {
				openOpts = append(openOpts, pdf.WithPassword(openPW))
			}
			doc, err := pdf.OpenFile(args[0], openOpts...)
			if err != nil {
				return err
			}
			defer doc.Close()

			var buf bytes.Buffer
			if len(recipCerts) > 0 {
				var recips []pdfcrypto.PublicKeyRecipient
				for _, path := range recipCerts {
					certs, err := loadPEMCerts(path)
					if err != nil {
						return err
					}
					for _, c := range certs {
						recips = append(recips, pdfcrypto.PublicKeyRecipient{Certificate: c})
					}
				}
				if err := doc.SavePublicKeyEncrypted(&buf, recips, true); err != nil {
					return err
				}
			} else {
				if userPW == "" && ownerPW == "" {
					return clierr.Usage("provide --user-password/--owner-password or --recipient-cert")
				}
				alg := pdfcrypto.AES256
				switch strings.ToLower(algName) {
				case "", "aes256":
					alg = pdfcrypto.AES256
				case "aes128":
					alg = pdfcrypto.AES128
				default:
					return clierr.Usage("unsupported algorithm %q (want aes256 or aes128)", algName)
				}
				if err := doc.SaveEncrypted(&buf, pdfcrypto.StandardOptions{
					UserPassword:  userPW,
					OwnerPassword: ownerPW,
					Algorithm:     alg,
				}); err != nil {
					return err
				}
			}
			if err := os.WriteFile(args[1], buf.Bytes(), 0o600); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(out, "Encrypted %s -> %s\n", args[0], args[1])
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&userPW, "user-password", "", "user open password")
	f.StringVar(&ownerPW, "owner-password", "", "owner permissions password (defaults to user password)")
	f.StringVar(&algName, "algorithm", "aes256", "cipher: aes256 (V=5/R=6) or aes128 (V=4/R=4)")
	f.StringVar(&openPW, "open-password", "", "existing password if input PDF is already encrypted")
	f.StringSliceVar(&recipCerts, "recipient-cert", nil, "PEM X.509 recipient certificate(s) for Adobe.PubSec public-key encryption")
	_ = cmd.RegisterFlagCompletionFunc("algorithm", cobrax.CompleteStatic("aes256", "aes128"))
	return cmd
}

func cmdDecrypt(out io.Writer) *cobra.Command {
	var (
		password      string
		certPath      string
		keyPath       string
		usePIV        bool
		readerQuery   string
		pivSlot       string
		pkcs11URI     string
		pkcs11Module  string
	)
	cmd := &cobra.Command{
		Use:               "decrypt <in.pdf> <out.pdf>",
		Short:             "decrypt a password- or public-key-encrypted PDF (software, PIV, or PKCS#11)",
		Args:              cobra.ExactArgs(2),
		ValidArgsFunction: cobrax.CompleteArgs(cobrax.CompleteFiles, cobrax.CompleteFiles),
		RunE: func(cmd *cobra.Command, args []string) error {
			var openOpts []pdf.OpenOption
			var cleanup func()
			switch {
			case usePIV:
				cert, key, closeFn, err := openPIVDecrypter(cmd.Context(), readerQuery, pivSlot)
				if err != nil {
					return err
				}
				cleanup = closeFn
				openOpts = append(openOpts, pdf.WithRecipient(cert, key))
			case pkcs11URI != "":
				cert, key, closeFn, err := openPKCS11Decrypter(pkcs11URI, pkcs11Module)
				if err != nil {
					return err
				}
				cleanup = closeFn
				openOpts = append(openOpts, pdf.WithRecipient(cert, key))
			case certPath != "" && keyPath != "":
				certs, err := loadPEMCerts(certPath)
				if err != nil {
					return err
				}
				key, err := loadPEMPrivateKey(keyPath)
				if err != nil {
					return err
				}
				openOpts = append(openOpts, pdf.WithRecipient(certs[0], key))
			default:
				openOpts = append(openOpts, pdf.WithPassword(password))
			}
			if cleanup != nil {
				defer cleanup()
			}

			doc, err := pdf.OpenFile(args[0], openOpts...)
			if err != nil {
				return err
			}
			defer doc.Close()

			var buf bytes.Buffer
			if err := doc.Decrypt(&buf); err != nil {
				return err
			}
			if err := os.WriteFile(args[1], buf.Bytes(), 0o600); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(out, "Decrypted %s -> %s\n", args[0], args[1])
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&password, "password", "", "user or owner password")
	f.StringVar(&certPath, "cert", "", "recipient PEM certificate (for Adobe.PubSec)")
	f.StringVar(&keyPath, "key", "", "recipient PEM private key (for Adobe.PubSec)")
	f.BoolVar(&usePIV, "piv", false, "decrypt Adobe.PubSec PDF using a hardware PIV smart card")
	f.StringVar(&readerQuery, "reader", "", "PC/SC reader index or substring (with --piv)")
	f.StringVar(&pivSlot, "slot", "9d", "PIV key management slot (default 9d)")
	f.StringVar(&pkcs11URI, "pkcs11", "", "RFC 7512 PKCS#11 URI for Adobe.PubSec decryption (requires cgo build)")
	f.StringVar(&pkcs11Module, "pkcs11-module", "", "fallback PKCS#11 module shared library path if omitted in URI")
	_ = cmd.RegisterFlagCompletionFunc("slot", cobrax.CompleteStatic("9d", "82", "83", "84", "85"))
	return cmd
}

func cmdSign(out io.Writer) *cobra.Command {
	var (
		certPath     string
		keyPath      string
		chainPath    string
		usePIV       bool
		readerQuery  string
		pivSlot      string
		pkcs11URI    string
		pkcs11Module string
		password     string
		name         string
		reason       string
		location     string
		pades        bool
		pss          bool
		docMDP       int
		rejectActive bool
		tsaURL       string
		tsaCAPath    string
		visible      bool
		rectSpec     string
		stampImage   string
		ltvCertPaths []string
		ltvCRLPaths  []string
		ltvOCSPPaths []string
	)
	cmd := &cobra.Command{
		Use:               "sign <in.pdf> <out.pdf>",
		Short:             "digitally sign a PDF via incremental update (software, PIV, or PKCS#11; CMS / PAdES B-B / B-T / B-LT)",
		Args:              cobra.ExactArgs(2),
		ValidArgsFunction: cobrax.CompleteArgs(cobrax.CompleteFiles, cobrax.CompleteFiles),
		RunE: func(cmd *cobra.Command, args []string) error {
			var (
				leafCert *x509.Certificate
				signer   crypto.Signer
				chain    []*x509.Certificate
				cleanup  func()
			)

			switch {
			case usePIV:
				c, s, closeFn, err := openPIVSigner(cmd.Context(), readerQuery, pivSlot)
				if err != nil {
					return err
				}
				leafCert, signer, cleanup = c, s, closeFn
			case pkcs11URI != "":
				c, s, closeFn, err := openPKCS11Signer(pkcs11URI, pkcs11Module)
				if err != nil {
					return err
				}
				leafCert, signer, cleanup = c, s, closeFn
			default:
				if certPath == "" || keyPath == "" {
					return clierr.Usage("provide --cert and --key, or --piv, or --pkcs11 <uri>")
				}
				certs, err := loadPEMCerts(certPath)
				if err != nil {
					return err
				}
				rawKey, err := loadPEMPrivateKey(keyPath)
				if err != nil {
					return err
				}
				s, ok := rawKey.(crypto.Signer)
				if !ok {
					return errors.New("private key does not implement crypto.Signer")
				}
				leafCert, signer = certs[0], s
				if len(certs) > 1 {
					chain = append(chain, certs[1:]...)
				}
			}
			if cleanup != nil {
				defer cleanup()
			}

			if chainPath != "" {
				extra, err := loadPEMCerts(chainPath)
				if err != nil {
					return err
				}
				chain = append(chain, extra...)
			}

			var tsaRoots *x509.CertPool
			if tsaCAPath != "" {
				var err error
				tsaRoots, err = loadCertPool(tsaCAPath)
				if err != nil {
					return err
				}
			}

			var rect [4]float64
			var appearance *sign.AppearanceOptions
			if rectSpec != "" {
				var err error
				rect, err = parseRectFlag(rectSpec)
				if err != nil {
					return clierr.Usage("%v", err)
				}
				visible = true
			}
			if visible || stampImage != "" {
				appearance = &sign.AppearanceOptions{}
				if stampImage != "" {
					imgBytes, err := os.ReadFile(stampImage)
					if err != nil {
						return err
					}
					appearance.Image = imgBytes
				}
			}

			var ltv *sign.DSSData
			if len(ltvCertPaths) > 0 || len(ltvCRLPaths) > 0 || len(ltvOCSPPaths) > 0 {
				ltv = &sign.DSSData{}
				ltv.AddCertificates(leafCert)
				ltv.AddCertificates(chain...)
				for _, p := range ltvCertPaths {
					cs, err := loadPEMCerts(p)
					if err != nil {
						return err
					}
					ltv.AddCertificates(cs...)
				}
				for _, p := range ltvCRLPaths {
					b, err := os.ReadFile(p)
					if err != nil {
						return err
					}
					ltv.CRLs = append(ltv.CRLs, unwrapPEMOrRaw(b, "X509 CRL"))
				}
				for _, p := range ltvOCSPPaths {
					b, err := os.ReadFile(p)
					if err != nil {
						return err
					}
					ltv.OCSPs = append(ltv.OCSPs, b)
				}
			}

			var openOpts []pdf.OpenOption
			if password != "" {
				openOpts = append(openOpts, pdf.WithPassword(password))
			}
			doc, err := pdf.OpenFile(args[0], openOpts...)
			if err != nil {
				return err
			}
			defer doc.Close()

			var buf bytes.Buffer
			if err := doc.Sign(&buf, sign.Options{
				Context:             cmd.Context(),
				Certificate:         leafCert,
				Chain:               chain,
				Signer:              signer,
				PAdES:               pades,
				PSS:                 pss,
				TSAURL:              tsaURL,
				TSARoots:            tsaRoots,
				LTV:                 ltv,
				Name:                name,
				Reason:              reason,
				Location:            location,
				DocMDP:              docMDP,
				Rect:                rect,
				Appearance:          appearance,
				RejectActiveContent: rejectActive,
			}); err != nil {
				return err
			}
			if err := os.WriteFile(args[1], buf.Bytes(), 0o600); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(out, "Signed %s -> %s\n", args[0], args[1])
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&certPath, "cert", "", "signer X.509 PEM certificate")
	f.StringVar(&keyPath, "key", "", "signer PEM private key")
	f.StringVar(&chainPath, "chain", "", "optional PEM certificate chain")
	f.BoolVar(&usePIV, "piv", false, "sign using a hardware PIV smart card over PC/SC (pure Go)")
	f.StringVar(&readerQuery, "reader", "", "PC/SC reader index or substring (with --piv)")
	f.StringVar(&pivSlot, "slot", "9c", "PIV signing slot: 9c, 9a, or 9e (default 9c)")
	f.StringVar(&pkcs11URI, "pkcs11", "", "RFC 7512 PKCS#11 URI for hardware signing (requires cgo build)")
	f.StringVar(&pkcs11Module, "pkcs11-module", "", "fallback PKCS#11 module shared library path if omitted in URI")
	f.StringVar(&password, "password", "", "password if input PDF is encrypted")
	f.StringVar(&name, "name", "", "signer display name (defaults to cert CN)")
	f.StringVar(&reason, "reason", "", "signing reason")
	f.StringVar(&location, "location", "", "signing location")
	f.BoolVar(&pades, "pades", false, "use PAdES (/ETSI.CAdES.detached with ESSCertIDv2)")
	f.BoolVar(&pss, "pss", false, "use RSASSA-PSS for RSA keys")
	f.IntVar(&docMDP, "docmdp", 0, "optional DocMDP certification level (1, 2, or 3)")
	f.BoolVar(&rejectActive, "reject-active-content", false, "refuse to sign if PDF contains scripts, auto-actions, XFA, or telemetry vectors")
	f.StringVar(&tsaURL, "tsa", "", "RFC 3161 Time-Stamping Authority URL (embeds PAdES B-T signature timestamp)")
	f.StringVar(&tsaCAPath, "tsa-ca", "", "PEM CA bundle to verify the TSA certificate chain")
	f.BoolVar(&visible, "visible", false, "render a visible signature appearance box on page 1")
	f.StringVar(&rectSpec, "rect", "", "visible signature rectangle llx,lly,urx,ury (implies --visible)")
	f.StringVar(&stampImage, "stamp-image", "", "optional JPEG/PNG logo inside visible signature stamp")
	f.StringSliceVar(&ltvCertPaths, "ltv-cert", nil, "additional PEM cert(s) to embed in /DSS (enables PAdES-LT)")
	f.StringSliceVar(&ltvCRLPaths, "ltv-crl", nil, "DER/PEM CRL file(s) to embed in /DSS (enables PAdES-LT)")
	f.StringSliceVar(&ltvOCSPPaths, "ltv-ocsp", nil, "DER OCSP response file(s) to embed in /DSS (enables PAdES-LT)")
	_ = cmd.RegisterFlagCompletionFunc("slot", cobrax.CompleteStatic("9c", "9a", "9e"))
	return cmd
}

func cmdTimestamp(out io.Writer) *cobra.Command {
	var (
		tsaURL    string
		tsaCAPath string
		password  string
	)
	cmd := &cobra.Command{
		Use:               "timestamp <in.pdf> <out.pdf>",
		Short:             "append an ISO 32000-2 §12.8.3.3 Document Timestamp (/ETSI.RFC3161) via incremental update",
		Args:              cobra.ExactArgs(2),
		ValidArgsFunction: cobrax.CompleteArgs(cobrax.CompleteFiles, cobrax.CompleteFiles),
		RunE: func(cmd *cobra.Command, args []string) error {
			var openOpts []pdf.OpenOption
			if password != "" {
				openOpts = append(openOpts, pdf.WithPassword(password))
			}
			doc, err := pdf.OpenFile(args[0], openOpts...)
			if err != nil {
				return err
			}
			defer doc.Close()

			var tsaRoots *x509.CertPool
			if tsaCAPath != "" {
				tsaRoots, err = loadCertPool(tsaCAPath)
				if err != nil {
					return err
				}
			}

			var buf bytes.Buffer
			if err := doc.AddTimestamp(&buf, sign.TimestampOptions{
				Context:  cmd.Context(),
				TSAURL:   tsaURL,
				TSARoots: tsaRoots,
			}); err != nil {
				return err
			}
			if err := os.WriteFile(args[1], buf.Bytes(), 0o600); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(out, "Timestamped %s -> %s\n", args[0], args[1])
			return nil
		},
	}
	cmd.Flags().StringVar(&tsaURL, "tsa", "", "RFC 3161 Time-Stamping Authority URL (required)")
	cmd.Flags().StringVar(&tsaCAPath, "tsa-ca", "", "PEM CA bundle to verify the TSA certificate chain")
	cmd.Flags().StringVar(&password, "password", "", "password if input PDF is encrypted")
	_ = cmd.MarkFlagRequired("tsa")
	return cmd
}

func cmdAudit(out io.Writer) *cobra.Command {
	var (
		password string
		failOn   string
	)
	cmd := &cobra.Command{
		Use:               "audit <file.pdf>",
		Short:             "scan a PDF for scripts, auto-actions, telemetry URIs, launchers, XFA, and external streams",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(cobrax.CompleteFiles),
		RunE: func(_ *cobra.Command, args []string) error {
			var opts []pdf.OpenOption
			if password != "" {
				opts = append(opts, pdf.WithPassword(password))
			}
			doc, err := pdf.OpenFile(args[0], opts...)
			if err != nil {
				return err
			}
			defer doc.Close()

			findings, err := doc.Audit()
			if err != nil {
				return err
			}
			if len(findings) == 0 {
				_, _ = fmt.Fprintln(out, "Clean: no active content or telemetry vectors found.")
				return nil
			}

			s := sheet.New(out)
			s.Header("severity", "object", "kind", "location", "detail")
			shouldFail := false
			for _, f := range findings {
				s.Row(f.Severity.String(), strconv.Itoa(f.ObjectNum), string(f.Kind), f.Location, f.Detail)
				switch strings.ToLower(failOn) {
				case "high":
					if f.Severity >= security.SeverityHigh {
						shouldFail = true
					}
				case "medium", "":
					if f.Severity >= security.SeverityMedium {
						shouldFail = true
					}
				case "any":
					shouldFail = true
				case "none":
				}
			}
			if err := s.Flush(); err != nil {
				return err
			}
			if shouldFail {
				return fmt.Errorf("found %d active-content or telemetry finding(s)", len(findings))
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&password, "password", "", "password to open an encrypted PDF")
	cmd.Flags().StringVar(&failOn, "fail-on", "medium", "exit non-zero on findings at or above: high, medium, any, or none")
	_ = cmd.RegisterFlagCompletionFunc("fail-on", cobrax.CompleteStatic("high", "medium", "any", "none"))
	return cmd
}

func cmdSanitize(out io.Writer) *cobra.Command {
	var (
		password     string
		keepLinks    bool
		keepEmbedded bool
		keepOpenDest bool
	)
	cmd := &cobra.Command{
		Use:               "sanitize <in.pdf> <out.pdf>",
		Short:             "strip scripts, automatic actions, telemetry URIs, launchers, XFA, and external streams from a PDF",
		Args:              cobra.ExactArgs(2),
		ValidArgsFunction: cobrax.CompleteArgs(cobrax.CompleteFiles, cobrax.CompleteFiles),
		RunE: func(_ *cobra.Command, args []string) error {
			var opts []pdf.OpenOption
			if password != "" {
				opts = append(opts, pdf.WithPassword(password))
			}
			doc, err := pdf.OpenFile(args[0], opts...)
			if err != nil {
				return err
			}
			defer doc.Close()

			rep, err := doc.Sanitize(security.SanitizeOptions{
				KeepLinkURIs:              keepLinks,
				KeepEmbeddedFiles:         keepEmbedded,
				KeepStaticOpenDestination: keepOpenDest,
			})
			if err != nil {
				return err
			}
			if err := doc.SaveFile(args[1]); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(out, "Sanitized %s -> %s (%d object(s) modified, %d finding(s) removed)\n",
				args[0], args[1], rep.ObjectsModified, len(rep.Removed))
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&password, "password", "", "password to open an encrypted PDF")
	f.BoolVar(&keepLinks, "keep-links", false, "preserve explicit user-clicked http/https /Link URI annotations")
	f.BoolVar(&keepEmbedded, "keep-embedded-files", false, "preserve embedded file attachments")
	f.BoolVar(&keepOpenDest, "keep-open-destination", false, "preserve static /OpenAction page destination arrays")
	return cmd
}

func cmdVerify(out io.Writer) *cobra.Command {
	var (
		caPath    string
		tsaCAPath string
		password  string
	)
	cmd := &cobra.Command{
		Use:               "verify <file.pdf>",
		Short:             "verify all digital signatures, RFC 3161 timestamps, and PAdES-LT /DSS metadata in a PDF",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(cobrax.CompleteFiles),
		RunE: func(_ *cobra.Command, args []string) error {
			var openOpts []pdf.OpenOption
			if password != "" {
				openOpts = append(openOpts, pdf.WithPassword(password))
			}
			doc, err := pdf.OpenFile(args[0], openOpts...)
			if err != nil {
				return err
			}
			defer doc.Close()

			var vopts sign.VerifyOptions
			if caPath != "" {
				vopts.Roots, err = loadCertPool(caPath)
				if err != nil {
					return err
				}
			}
			if tsaCAPath != "" {
				vopts.TSARoots, err = loadCertPool(tsaCAPath)
				if err != nil {
					return err
				}
			}

			results, err := doc.VerifySignatures(vopts)
			if err != nil {
				return err
			}
			if len(results) == 0 {
				_, _ = fmt.Fprintln(out, "No signatures found.")
				return nil
			}

			s := sheet.New(out)
			s.Header("field", "subfilter", "signer", "timestamp", "ltv", "scope", "status")
			anyFail := false
			for _, r := range results {
				signer := r.Name
				if len(r.Signers) > 0 {
					signer = r.Signers[0].Subject.CommonName
				}
				tsCol := "-"
				if r.TimestampValid {
					tsCol = r.Timestamp.UTC().Format("2006-01-02 15:04:05Z")
				} else if r.TimestampErr != nil {
					tsCol = "INVALID"
					anyFail = true
				}
				ltvCol := "-"
				if r.DSS.Present {
					ltvCol = fmt.Sprintf("DSS(%dc/%dr/%do)", r.DSS.CertCount, r.DSS.CRLCount, r.DSS.OCSPCount)
					if r.DSS.VRIMatched {
						ltvCol += "+VRI"
					}
				}
				scope := "revision"
				if r.CoversWholeDocument {
					scope = "whole-doc"
				}
				status := "VALID"
				if !r.Valid || r.Err != nil {
					anyFail = true
					status = fmt.Sprintf("INVALID (%v)", r.Err)
				} else if r.ChainVerified {
					status = "VALID (trusted)"
				}
				s.Row(r.FieldName, r.SubFilter, signer, tsCol, ltvCol, scope, status)
			}
			if err := s.Flush(); err != nil {
				return err
			}
			if anyFail {
				return errors.New("one or more PDF signatures or timestamps failed verification")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&caPath, "ca", "", "PEM CA bundle for signer X.509 chain verification")
	cmd.Flags().StringVar(&tsaCAPath, "tsa-ca", "", "PEM CA bundle for RFC 3161 TSA chain verification")
	cmd.Flags().StringVar(&password, "password", "", "password if PDF is encrypted")
	return cmd
}

func cmdForms(out io.Writer) *cobra.Command {
	var password string
	cmd := &cobra.Command{
		Use:               "forms <file.pdf>",
		Short:             "list interactive AcroForm fields and current values",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(cobrax.CompleteFiles),
		RunE: func(_ *cobra.Command, args []string) error {
			var opts []pdf.OpenOption
			if password != "" {
				opts = append(opts, pdf.WithPassword(password))
			}
			doc, err := pdf.OpenFile(args[0], opts...)
			if err != nil {
				return err
			}
			defer doc.Close()

			fields, err := doc.FormFields()
			if err != nil {
				return err
			}
			if len(fields) == 0 {
				_, _ = fmt.Fprintln(out, "No AcroForm fields found.")
				return nil
			}
			s := sheet.New(out)
			s.Header("name", "type", "page", "value")
			for _, ff := range fields {
				p := "-"
				if ff.PageIndex >= 0 {
					p = strconv.Itoa(ff.PageIndex + 1)
				}
				s.Row(ff.Name, ff.Type, p, ff.Value)
			}
			return s.Flush()
		},
	}
	cmd.Flags().StringVar(&password, "password", "", "password to open an encrypted PDF")
	return cmd
}

func cmdFillForm(out io.Writer) *cobra.Command {
	var (
		password string
		flatten  bool
	)
	cmd := &cobra.Command{
		Use:   "fill-form <in.pdf> <out.pdf> <field=value>...",
		Short: "fill AcroForm text/checkbox fields and optionally flatten them",
		Args:  cobra.MinimumNArgs(3),
		RunE: func(_ *cobra.Command, args []string) error {
			vals := make(map[string]string, len(args)-2)
			for _, kv := range args[2:] {
				k, v, ok := strings.Cut(kv, "=")
				if !ok || strings.TrimSpace(k) == "" {
					return clierr.Usage("expected field=value argument, got %q", kv)
				}
				vals[strings.TrimSpace(k)] = v
			}
			var opts []pdf.OpenOption
			if password != "" {
				opts = append(opts, pdf.WithPassword(password))
			}
			doc, err := pdf.OpenFile(args[0], opts...)
			if err != nil {
				return err
			}
			defer doc.Close()

			if err := doc.FillForm(vals); err != nil {
				return err
			}
			if flatten {
				if err := doc.FlattenForm(); err != nil {
					return err
				}
			}
			if err := doc.SaveFile(args[1]); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(out, "Updated %d form field(s) -> %s\n", len(vals), args[1])
			return nil
		},
	}
	cmd.Flags().StringVar(&password, "password", "", "password to open an encrypted PDF")
	cmd.Flags().BoolVar(&flatten, "flatten", false, "bake form appearances into page content and remove interactive widgets")
	return cmd
}

func cmdOutlines(out io.Writer) *cobra.Command {
	var password string
	cmd := &cobra.Command{
		Use:               "outlines <file.pdf>",
		Short:             "display the PDF bookmark / outline tree",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(cobrax.CompleteFiles),
		RunE: func(_ *cobra.Command, args []string) error {
			var opts []pdf.OpenOption
			if password != "" {
				opts = append(opts, pdf.WithPassword(password))
			}
			doc, err := pdf.OpenFile(args[0], opts...)
			if err != nil {
				return err
			}
			defer doc.Close()

			items, err := doc.Outlines()
			if err != nil {
				return err
			}
			if len(items) == 0 {
				_, _ = fmt.Fprintln(out, "No outlines found.")
				return nil
			}
			var printTree func(list []pdf.OutlineItem, depth int)
			printTree = func(list []pdf.OutlineItem, depth int) {
				indent := strings.Repeat("  ", depth)
				for _, it := range list {
					if it.PageIndex >= 0 {
						_, _ = fmt.Fprintf(out, "%s- %s (page %d)\n", indent, it.Title, it.PageIndex+1)
					} else {
						_, _ = fmt.Fprintf(out, "%s- %s\n", indent, it.Title)
					}
					printTree(it.Children, depth+1)
				}
			}
			printTree(items, 0)
			return nil
		},
	}
	cmd.Flags().StringVar(&password, "password", "", "password to open an encrypted PDF")
	return cmd
}

func cmdWatermark(out io.Writer) *cobra.Command {
	var (
		password string
		fontSize float64
		angle    float64
		opacity  float64
	)
	cmd := &cobra.Command{
		Use:   "watermark <in.pdf> <out.pdf> <text>",
		Short: "stamp a translucent diagonal watermark across every page of a PDF",
		Args:  cobra.ExactArgs(3),
		RunE: func(_ *cobra.Command, args []string) error {
			var opts []pdf.OpenOption
			if password != "" {
				opts = append(opts, pdf.WithPassword(password))
			}
			doc, err := pdf.OpenFile(args[0], opts...)
			if err != nil {
				return err
			}
			defer doc.Close()

			if err := doc.AddWatermark(args[2], pdf.WatermarkOptions{
				FontSize: fontSize,
				AngleDeg: angle,
				Opacity:  opacity,
			}); err != nil {
				return err
			}
			if err := doc.SaveFile(args[1]); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(out, "Watermarked %s (%d page(s)) -> %s\n", args[0], doc.PageCount(), args[1])
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&password, "password", "", "password to open an encrypted PDF")
	f.Float64Var(&fontSize, "font-size", 48, "watermark font size in points")
	f.Float64Var(&angle, "angle", 45, "rotation angle in degrees")
	f.Float64Var(&opacity, "opacity", 0.25, "opacity in (0..1]")
	return cmd
}

func cmdCompress(out io.Writer) *cobra.Command {
	var password string
	cmd := &cobra.Command{
		Use:               "compress <in.pdf> <out.pdf>",
		Short:             "rewrite a PDF using compressed Object Streams (/ObjStm) and Cross-Reference Stream (/XRef)",
		Args:              cobra.ExactArgs(2),
		ValidArgsFunction: cobrax.CompleteArgs(cobrax.CompleteFiles, cobrax.CompleteFiles),
		RunE: func(_ *cobra.Command, args []string) error {
			var opts []pdf.OpenOption
			if password != "" {
				opts = append(opts, pdf.WithPassword(password))
			}
			doc, err := pdf.OpenFile(args[0], opts...)
			if err != nil {
				return err
			}
			defer doc.Close()

			var buf bytes.Buffer
			if err := doc.SaveCompressed(&buf); err != nil {
				return err
			}
			if err := os.WriteFile(args[1], buf.Bytes(), 0o600); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(out, "Compressed %s -> %s (%d bytes)\n", args[0], args[1], buf.Len())
			return nil
		},
	}
	cmd.Flags().StringVar(&password, "password", "", "password to open an encrypted PDF")
	return cmd
}

func loadCertPool(path string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("no valid CA certificates in %s", path)
	}
	return pool, nil
}

func parseRectFlag(spec string) ([4]float64, error) {
	parts := strings.Split(spec, ",")
	if len(parts) != 4 {
		return [4]float64{}, fmt.Errorf("invalid --rect %q: want llx,lly,urx,ury", spec)
	}
	var out [4]float64
	for i, p := range parts {
		v, err := strconv.ParseFloat(strings.TrimSpace(p), 64)
		if err != nil {
			return [4]float64{}, fmt.Errorf("invalid --rect coordinate %q: %w", p, err)
		}
		out[i] = v
	}
	return out, nil
}

func unwrapPEMOrRaw(data []byte, wantType string) []byte {
	if blk, _ := pem.Decode(data); blk != nil && (wantType == "" || blk.Type == wantType) {
		return blk.Bytes
	}
	return data
}

func cmdMerge(out io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "merge <out.pdf> <in1.pdf> <in2.pdf>...",
		Short: "merge multiple PDF documents into one",
		Args:  cobra.MinimumNArgs(3),
		RunE: func(_ *cobra.Command, args []string) error {
			dst := pdf.New()
			defer dst.Close()
			for _, path := range args[1:] {
				src, err := pdf.OpenFile(path)
				if err != nil {
					return fmt.Errorf("%s: %w", path, err)
				}
				err = dst.Merge(src)
				src.Close()
				if err != nil {
					return fmt.Errorf("merge %s: %w", path, err)
				}
			}
			if err := dst.SaveFile(args[0]); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(out, "Merged %d files (%d pages) -> %s\n", len(args)-1, dst.PageCount(), args[0])
			return nil
		},
	}
}

func cmdExtractPages(out io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "extract-pages <in.pdf> <out.pdf> <pages>",
		Short: "extract 1-based pages or ranges (e.g. 1,3-5) into a new PDF",
		Args:  cobra.ExactArgs(3),
		RunE: func(_ *cobra.Command, args []string) error {
			indices, err := parsePageSpec(args[2])
			if err != nil {
				return clierr.Usage("%v", err)
			}
			src, err := pdf.OpenFile(args[0])
			if err != nil {
				return err
			}
			defer src.Close()
			dst, err := src.ExtractPages(indices...)
			if err != nil {
				return err
			}
			defer dst.Close()
			if err := dst.SaveFile(args[1]); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(out, "Extracted %d page(s) -> %s\n", dst.PageCount(), args[1])
			return nil
		},
	}
}

func parsePageSpec(spec string) ([]int, error) {
	var out []int
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if a, b, ok := strings.Cut(part, "-"); ok {
			start, err1 := strconv.Atoi(strings.TrimSpace(a))
			end, err2 := strconv.Atoi(strings.TrimSpace(b))
			if err1 != nil || err2 != nil || start < 1 || end < start {
				return nil, fmt.Errorf("invalid page range %q", part)
			}
			for p := start; p <= end; p++ {
				out = append(out, p-1)
			}
		} else {
			p, err := strconv.Atoi(part)
			if err != nil || p < 1 {
				return nil, fmt.Errorf("invalid page number %q", part)
			}
			out = append(out, p-1)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("empty page selection")
	}
	return out, nil
}

func loadPEMCerts(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	for len(data) > 0 {
		var blk *pem.Block
		blk, data = pem.Decode(data)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("no PEM CERTIFICATE blocks found in %s", path)
	}
	return certs, nil
}

func loadPEMPrivateKey(path string) (any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(data)
	if blk == nil {
		return nil, fmt.Errorf("no PEM block found in %s", path)
	}
	if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
		return k, nil
	}
	return nil, fmt.Errorf("unsupported private key format in %s", path)
}
