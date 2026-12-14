package sign

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"math"
	"strings"
	"time"

	"github.com/smartcard-go/pdf/syntax"
)

// AppearanceOptions customizes a visible signature widget appearance stream
// (/AP << /N <Form XObject> >>).
type AppearanceOptions struct {
	// Lines overrides the default text lines inside the signature box.
	// When empty, standard signer CN, UTC date, reason, and location lines are rendered.
	Lines []string

	// Image optionally embeds a JPEG or PNG stamp/logo on the left side of the
	// visible signature box.
	Image []byte

	// Colors in DeviceRGB [0..1]. Zero values select clean defaults.
	BackgroundColor *[3]float64
	BorderColor     *[3]float64
	TextColor       *[3]float64
}

func buildSignatureAppearance(
	store *syntax.Store,
	rect [4]float64,
	name, reason, location string,
	sigTime time.Time,
	opts *AppearanceOptions,
) (syntax.IndirectRef, error) {
	w := math.Abs(rect[2] - rect[0])
	h := math.Abs(rect[3] - rect[1])
	if w < 10 || h < 10 {
		return syntax.IndirectRef{}, fmt.Errorf("pdf/sign: visible signature rect %.1fx%.1f is too small", w, h)
	}

	bg := [3]float64{0.97, 0.98, 1.0}
	border := [3]float64{0.20, 0.35, 0.55}
	textCol := [3]float64{0.10, 0.12, 0.16}
	var lines []string
	var imgBytes []byte
	if opts != nil {
		if opts.BackgroundColor != nil {
			bg = *opts.BackgroundColor
		}
		if opts.BorderColor != nil {
			border = *opts.BorderColor
		}
		if opts.TextColor != nil {
			textCol = *opts.TextColor
		}
		lines = opts.Lines
		imgBytes = opts.Image
	}

	if len(lines) == 0 {
		signerLabel := name
		if signerLabel == "" {
			signerLabel = "Unknown Signer"
		}
		lines = append(lines, "Digitally signed by "+signerLabel)
		lines = append(lines, "Date: "+sigTime.UTC().Format("2006-01-02 15:04:05 UTC"))
		if reason != "" {
			lines = append(lines, "Reason: "+reason)
		}
		if location != "" {
			lines = append(lines, "Location: "+location)
		}
	}

	// Build /Resources with Helvetica (WinAnsiEncoding) and optional image XObject.
	fontDict := syntax.NewDict()
	fontDict.Set("Type", syntax.Name("Font"))
	fontDict.Set("Subtype", syntax.Name("Type1"))
	fontDict.Set("BaseFont", syntax.Name("Helvetica"))
	fontDict.Set("Encoding", syntax.Name("WinAnsiEncoding"))
	fontRef := store.Alloc(fontDict)

	fonts := syntax.NewDict()
	fonts.Set("F1", fontRef)

	res := syntax.NewDict()
	res.Set("Font", fonts)

	var ops bytes.Buffer
	// Background fill + crisp border + top accent bar.
	fmt.Fprintf(&ops, "q\n%.3f %.3f %.3f rg\n0 0 %.2f %.2f re f\n", bg[0], bg[1], bg[2], w, h)
	fmt.Fprintf(&ops, "%.3f %.3f %.3f RG\n1 w\n0.5 0.5 %.2f %.2f re S\n", border[0], border[1], border[2], w-1, h-1)
	fmt.Fprintf(&ops, "%.3f %.3f %.3f rg\n0 %.2f %.2f 3 re f\nQ\n", border[0], border[1], border[2], h-3, w)

	textX := 8.0
	if len(imgBytes) > 0 {
		imgRef, imgW, imgH, err := allocAppearanceImage(store, imgBytes)
		if err != nil {
			return syntax.IndirectRef{}, err
		}
		xobjs := syntax.NewDict()
		xobjs.Set("Im1", imgRef)
		res.Set("XObject", xobjs)

		pad := 6.0
		maxImgH := h - 2*pad - 3
		maxImgW := w * 0.28
		scale := math.Min(maxImgW/float64(imgW), maxImgH/float64(imgH))
		drawW := float64(imgW) * scale
		drawH := float64(imgH) * scale
		drawY := pad + (maxImgH-drawH)/2
		fmt.Fprintf(&ops, "q\n%.2f 0 0 %.2f %.2f %.2f cm\n/Im1 Do\nQ\n", drawW, drawH, pad, drawY)
		textX = pad + drawW + 8.0
	}

	// Choose font size cleanly to fit box height and line count.
	availH := h - 14.0
	lineStep := availH / float64(len(lines))
	fontSize := math.Min(10.0, lineStep*0.72)
	if fontSize < 5.0 {
		fontSize = 5.0
	}
	topY := h - 7.0 - fontSize

	fmt.Fprintf(&ops, "BT\n%.3f %.3f %.3f rg\n/F1 %.2f Tf\n", textCol[0], textCol[1], textCol[2], fontSize)
	for i, line := range lines {
		y := topY - float64(i)*lineStep
		if y < 3 {
			break
		}
		fmt.Fprintf(&ops, "1 0 0 1 %.2f %.2f Tm\n", textX, y)
		syntax.NewLiteralString(encodeWinAnsiSimple(line)).Encode(&ops)
		ops.WriteString(" Tj\n")
	}
	ops.WriteString("ET\n")

	compressed, err := syntax.EncodeFlate(ops.Bytes())
	if err != nil {
		return syntax.IndirectRef{}, err
	}

	formDict := syntax.NewDict()
	formDict.Set("Type", syntax.Name("XObject"))
	formDict.Set("Subtype", syntax.Name("Form"))
	formDict.Set("FormType", syntax.Int(1))
	formDict.Set("BBox", syntax.NewArray(syntax.Int(0), syntax.Int(0), syntax.Real(w), syntax.Real(h)))
	formDict.Set("Resources", res)
	formDict.Set("Filter", syntax.Name("FlateDecode"))

	return store.Alloc(syntax.NewStream(formDict, compressed)), nil
}

func allocAppearanceImage(store *syntax.Store, imgBytes []byte) (syntax.IndirectRef, int, int, error) {
	if len(imgBytes) >= 2 && imgBytes[0] == 0xFF && imgBytes[1] == 0xD8 {
		cfg, _, err := image.DecodeConfig(bytes.NewReader(imgBytes))
		if err != nil {
			return syntax.IndirectRef{}, 0, 0, fmt.Errorf("pdf/sign: decode JPEG appearance image: %w", err)
		}
		d := syntax.NewDict()
		d.Set("Type", syntax.Name("XObject"))
		d.Set("Subtype", syntax.Name("Image"))
		d.Set("Width", syntax.Int(cfg.Width))
		d.Set("Height", syntax.Int(cfg.Height))
		d.Set("ColorSpace", syntax.Name("DeviceRGB"))
		d.Set("BitsPerComponent", syntax.Int(8))
		d.Set("Filter", syntax.Name("DCTDecode"))
		return store.Alloc(syntax.NewStream(d, imgBytes)), cfg.Width, cfg.Height, nil
	}

	img, _, err := image.Decode(bytes.NewReader(imgBytes))
	if err != nil {
		return syntax.IndirectRef{}, 0, 0, fmt.Errorf("pdf/sign: decode appearance image: %w", err)
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= 0 || h <= 0 {
		return syntax.IndirectRef{}, 0, 0, errors.New("pdf/sign: empty appearance image")
	}

	rgb := make([]byte, 0, w*h*3)
	alpha := make([]byte, 0, w*h)
	hasAlpha := false
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			r, g, bl, a := img.At(x, y).RGBA()
			rgb = append(rgb, byte(r>>8), byte(g>>8), byte(bl>>8))
			a8 := byte(a >> 8)
			alpha = append(alpha, a8)
			if a8 != 0xFF {
				hasAlpha = true
			}
		}
	}

	var rgbBuf bytes.Buffer
	zw := zlib.NewWriter(&rgbBuf)
	_, _ = zw.Write(rgb)
	_ = zw.Close()

	d := syntax.NewDict()
	d.Set("Type", syntax.Name("XObject"))
	d.Set("Subtype", syntax.Name("Image"))
	d.Set("Width", syntax.Int(w))
	d.Set("Height", syntax.Int(h))
	d.Set("ColorSpace", syntax.Name("DeviceRGB"))
	d.Set("BitsPerComponent", syntax.Int(8))
	d.Set("Filter", syntax.Name("FlateDecode"))

	if hasAlpha {
		var aBuf bytes.Buffer
		az := zlib.NewWriter(&aBuf)
		_, _ = az.Write(alpha)
		_ = az.Close()
		smDict := syntax.NewDict()
		smDict.Set("Type", syntax.Name("XObject"))
		smDict.Set("Subtype", syntax.Name("Image"))
		smDict.Set("Width", syntax.Int(w))
		smDict.Set("Height", syntax.Int(h))
		smDict.Set("ColorSpace", syntax.Name("DeviceGray"))
		smDict.Set("BitsPerComponent", syntax.Int(8))
		smDict.Set("Filter", syntax.Name("FlateDecode"))
		d.Set("SMask", store.Alloc(syntax.NewStream(smDict, aBuf.Bytes())))
	}
	return store.Alloc(syntax.NewStream(d, rgbBuf.Bytes())), w, h, nil
}

// encodeWinAnsiSimple encodes a UTF-8 string into Windows-1252 (PDF WinAnsiEncoding).
func encodeWinAnsiSimple(s string) []byte {
	var buf bytes.Buffer
	for _, r := range s {
		switch {
		case r >= 0x20 && r <= 0x7E:
			buf.WriteByte(byte(r))
		case r >= 0xA0 && r <= 0xFF:
			buf.WriteByte(byte(r))
		case r == '€':
			buf.WriteByte(0x80)
		case r == '–':
			buf.WriteByte(0x96)
		case r == '—':
			buf.WriteByte(0x97)
		case r == '‘':
			buf.WriteByte(0x91)
		case r == '’':
			buf.WriteByte(0x92)
		case r == '“':
			buf.WriteByte(0x93)
		case r == '”':
			buf.WriteByte(0x94)
		default:
			if strings.TrimSpace(string(r)) == "" {
				buf.WriteByte(' ')
			} else {
				var tmp [4]byte
				binary.BigEndian.PutUint32(tmp[:], uint32(r))
				buf.WriteByte('?')
			}
		}
	}
	return buf.Bytes()
}
