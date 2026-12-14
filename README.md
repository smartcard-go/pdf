# pdf

Pure-Go (`CGO_ENABLED=0`), ISO 32000-1 / ISO 32000-2 compliant PDF SDK and CLI
built for **Go 1.27** (using generic methods) supporting viewing, creating,
editing, incremental updates, password & public-key encryption/decryption, and
CMS / PAdES digital signatures via `crypto.Signer`.

## Features

- **Full PDF syntax engine (`syntax/`)**: Lexer, parser, classic `xref` tables,
  PDF 1.5+ cross-reference streams (`/Type /XRef`), compressed object streams
  (`/Type /ObjStm`), `/Prev` revision chains, hybrid `/XRefStm`, stream filters
  (`FlateDecode` & `LZWDecode` with `EarlyChange` and PNG/TIFF predictors,
  `ASCIIHexDecode`, `ASCII85Decode`, `RunLengthDecode`), full canonical writer,
  PDF 1.5+/2.0 compressed writer (`SaveCompressed`), and byte-preserving
  incremental updates.
- **Go 1.27 generic methods**: Type-safe object access directly on receivers —
  `doc.CatalogFieldAs[*syntax.Dict]("Pages")`, `doc.ResolveAs[T](obj)`,
  `doc.GetObjectAs[T](ref)`, `dict.GetAs[T](key)`, and `arr.AtAs[T](i)`.
- **Page Content, Forms & Outlines**:
  - `WinAnsiEncoding` text drawing & extraction (ASCII + Western European/Nordic characters like `åäöÅÄÖ€—–`).
  - JPEG (`DCTDecode`) and PNG (`FlateDecode` + 8-bit `/SMask` alpha) image embedding (`p.DrawImage`) and rotated translucent watermarks (`p.DrawWatermark`, `doc.AddWatermark`).
  - AcroForm inspection, creation, filling, and flattening (`doc.FormFields`, `doc.AddTextField`, `doc.AddCheckbox`, `doc.FillForm`, `doc.FlattenForm`).
  - Bookmarks / Outlines reading & writing (`doc.Outlines`, `doc.SetOutlines`).
- **Encryption & Decryption (`crypto/`)**:
  - ISO 32000-2 §7.6.4 Standard Password Security Handler:
    - **AES-256 (V=5, R=6, PDF 2.0)** with Algorithm 2.B hardened hash & `/Perms` integrity verification
    - **AES-256 (V=5, R=5)** read support
    - **AES-128 (V=4, R=4)** & **RC4-40/128 (V=1/2/4, R=2/3/4)**
  - ISO 32000-2 §7.6.5 Public-Key Security Handler (`Adobe.PubSec` / `adbe.pkcs7.s5`, AES-256) backed by `smartcard-go/cms` `EnvelopedData` (decrypt with any `crypto.Decrypter` or `cms.KeyAgreement`, including PIV smartcards and PKCS#11 tokens).
- **Digital Signatures (`sign/`)**:
  - ISO 32000-2 §12.8 detached CMS (`adbe.pkcs7.detached`), **PAdES B-B** (`ETSI.CAdES.detached` with RFC 5035 `ESSCertIDv2`), **PAdES B-T** (embedded RFC 3161 signature timestamp via `cms/tsa`), **PAdES B-LT / LTV** (`/Root /DSS` + `/VRI` with Certs, CRLs, and OCSP responses), and ISO 32000-2 §12.8.3.3 **Document Timestamps** (`/Type /DocTimeStamp`, `/SubFilter /ETSI.RFC3161`).
  - Visible signature appearance stamps (`/AP << /N <Form XObject> >>`) with optional JPEG/PNG logos.
  - Works with any `crypto.Signer` (software RSA/ECDSA/Ed25519, `*piv.Signer`, `pkcs11/client.Signer`).
  - Byte-preserving incremental updates supporting multi-signature countersigning and DocMDP certification (`/P 1|2|3`).
  - Full verification of `/ByteRange` integrity, tamper detection, `CoversWholeDocument`, CMS `SignedData`, RFC 3161 timestamps, `/DSS` + `/VRI`, and X.509 trust chains.
- **Active Content & Telemetry Protection (`security/`)**:
  - `doc.Audit()` scans every live PDF object for `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/SubmitForm`, `/ImportData`, `/GoToR`/`/GoToE`, `/XFA`, `/RichMedia`, `/EmbeddedFiles`, `/URI` tracking beacons, and external `/F`/`/URL` stream specs.
  - `doc.Sanitize(opts)` strips active scripts and telemetry vectors cleanly while preserving digital signature dictionaries (`/Type /Sig`).
  - `sign.Options.RejectActiveContent` refuses to sign PDFs containing scripts, auto-actions, XFA, or tracking beacons.
- **Cross-validated** in CI and unit tests against `qpdf` (structure, `/ObjStm` + `/XRef` compression, bidirectional AES-256/AES-128/RC4 encryption & decryption), Poppler (`pdfsig`, `pdfinfo`, `pdftotext`), `openssl ts`, and virtual PIV smartcards (`pivtest`).

## Quick Example (Go 1.27)

```go
doc := pdf.New()
defer doc.Close()

_ = doc.SetMetadata(pdf.Metadata{Title: "Signed Contract", Author: "Alice"})
p, _ := doc.AddPage(pdf.PageSizeA4[0], pdf.PageSizeA4[1])
_ = p.DrawText(18, 72, 750, "Signed with hardware crypto.Signer — Göteborg ÅÄÖ")

// Go 1.27 generic method on *pdf.Document and *syntax.Dict:
pages, _ := doc.CatalogFieldAs[*syntax.Dict]("Pages")
count, _ := pages.GetAs[syntax.Int]("Count")
_ = count

var signed bytes.Buffer
err := doc.Sign(&signed, sign.Options{
    Certificate:         cert,
    Signer:              signer, // any crypto.Signer (software, *piv.Signer, pkcs11)
    PAdES:               true,
    TSAURL:              "https://freetsa.org/tsr", // PAdES B-T
    RejectActiveContent: true,
    Rect:                [4]float64{40, 40, 280, 110}, // visible stamp
    Reason:              "Approved",
})
```

## CLI

```bash
pdf info document.pdf
pdf text document.pdf
pdf audit untrusted.pdf
pdf sanitize untrusted.pdf clean.pdf
pdf encrypt in.pdf enc.pdf --user-password secret --algorithm aes256
pdf decrypt enc.pdf plain.pdf --piv --slot 9d
pdf sign in.pdf signed.pdf --piv --slot 9c --pades --tsa https://freetsa.org/tsr --visible --reject-active-content
pdf timestamp signed.pdf timestamped.pdf --tsa https://freetsa.org/tsr
pdf verify timestamped.pdf --ca ca.pem --tsa-ca tsa-ca.pem
pdf forms form.pdf
pdf fill-form form.pdf filled.pdf name="Åsa Lindström" agree=true --flatten
pdf outlines book.pdf
pdf watermark in.pdf draft.pdf CONFIDENTIAL --opacity 0.25
pdf compress in.pdf compact.pdf
pdf merge out.pdf a.pdf b.pdf
pdf extract-pages in.pdf subset.pdf 1,3-5
```

## License

MIT — see [LICENSE](LICENSE).
