package pdf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"math"

	"github.com/smartcard-go/pdf/syntax"
)

// DrawImage embeds a JPEG (DCTDecode passthrough) or PNG (FlateDecode DeviceRGB
// + optional 8-bit /SMask alpha channel) image onto p inside the rectangle
// (x, y) with dimensions width x height in PDF points.
func (p *Page) DrawImage(imgData []byte, x, y, width, height float64) error {
	if len(imgData) == 0 {
		return errors.New("pdf: empty image data")
	}
	if width <= 0 || height <= 0 {
		return fmt.Errorf("pdf: invalid image dimensions %.2fx%.2f", width, height)
	}

	var imgRef syntax.IndirectRef
	var err error
	if len(imgData) >= 2 && imgData[0] == 0xFF && imgData[1] == 0xD8 {
		imgRef, err = embedJPEG(p.doc.store, imgData)
	} else {
		imgRef, err = embedDecodedImage(p.doc.store, imgData)
	}
	if err != nil {
		return err
	}

	name, err := p.registerResource("XObject", "Im", imgRef)
	if err != nil {
		return err
	}

	var ops bytes.Buffer
	fmt.Fprintf(&ops, "q\n%.2f 0 0 %.2f %.2f %.2f cm\n/%s Do\nQ\n", width, height, x, y, name)
	return p.AppendContent(ops.Bytes())
}

// WatermarkOptions customizes diagonal/translucent text watermarks drawn by
// [Page.DrawWatermark] and [Document.AddWatermark].
type WatermarkOptions struct {
	// FontSize in PDF points (default 48).
	FontSize float64
	// AngleDeg counter-clockwise rotation angle in degrees (default 45).
	AngleDeg float64
	// Opacity in (0..1] using PDF /ExtGState /ca and /CA (default 0.25).
	Opacity float64
	// Color in DeviceRGB [0..1] (default light gray [0.5, 0.5, 0.5]).
	Color *[3]float64
}

// DrawWatermark stamps translucent rotated text across the center of p using a
// PDF /ExtGState opacity dictionary.
func (p *Page) DrawWatermark(text string, opts WatermarkOptions) error {
	if text == "" {
		return errors.New("pdf: empty watermark text")
	}
	if err := p.ensureStandardFont("F1", "Helvetica"); err != nil {
		return err
	}

	fontSize := opts.FontSize
	if fontSize <= 0 {
		fontSize = 48
	}
	angleDeg := opts.AngleDeg
	if angleDeg == 0 {
		angleDeg = 45
	}
	opacity := opts.Opacity
	if opacity <= 0 || opacity > 1 {
		opacity = 0.25
	}
	col := [3]float64{0.5, 0.5, 0.5}
	if opts.Color != nil {
		col = *opts.Color
	}

	gsDict := syntax.NewDict()
	gsDict.Set("Type", syntax.Name("ExtGState"))
	gsDict.Set("ca", syntax.Real(opacity))
	gsDict.Set("CA", syntax.Real(opacity))
	gsRef := p.doc.store.Alloc(gsDict)
	gsName, err := p.registerResource("ExtGState", "GS", gsRef)
	if err != nil {
		return err
	}

	box, err := p.MediaBox()
	if err != nil {
		box = [4]float64{0, 0, PageSizeA4[0], PageSizeA4[1]}
	}
	cx := (box[0] + box[2]) / 2
	cy := (box[1] + box[3]) / 2
	// Approximate Helvetica string width to center the rotated watermark.
	estWidth := float64(len([]rune(text))) * fontSize * 0.52
	rad := angleDeg * math.Pi / 180
	cosA := math.Cos(rad)
	sinA := math.Sin(rad)
	tx := cx - (estWidth/2)*cosA + (fontSize/3)*sinA
	ty := cy - (estWidth/2)*sinA - (fontSize/3)*cosA

	var ops bytes.Buffer
	fmt.Fprintf(&ops, "q\n/%s gs\n%.3f %.3f %.3f rg\nBT\n/F1 %.2f Tf\n%.4f %.4f %.4f %.4f %.2f %.2f Tm\n",
		gsName, col[0], col[1], col[2], fontSize, cosA, sinA, -sinA, cosA, tx, ty)
	syntax.NewLiteralString(encodeWinAnsi(text)).Encode(&ops)
	ops.WriteString(" Tj\nET\nQ\n")
	return p.AppendContent(ops.Bytes())
}

// AddWatermark applies [Page.DrawWatermark] to every page in d.
func (d *Document) AddWatermark(text string, opts WatermarkOptions) error {
	pages, err := d.Pages()
	if err != nil {
		return err
	}
	for _, p := range pages {
		if err := p.DrawWatermark(text, opts); err != nil {
			return err
		}
	}
	return nil
}

// registerResource adds ref under Page /Resources /<category> with a unique
// name starting with prefix (e.g. "Im1", "GS1").
func (p *Page) registerResource(category syntax.Name, prefix string, ref syntax.IndirectRef) (syntax.Name, error) {
	dict, err := p.Dict()
	if err != nil {
		return "", err
	}
	cp := dict.Clone().(*syntax.Dict)

	var res *syntax.Dict
	if rawRes, ok := cp.Get("Resources"); ok {
		if r, err := p.doc.store.ResolveAs[*syntax.Dict](rawRes); err == nil {
			res = r.Clone().(*syntax.Dict)
		}
	}
	if res == nil {
		res = syntax.NewDict()
	}

	var sub *syntax.Dict
	if rawSub, ok := res.Get(category); ok {
		if d, err := p.doc.store.ResolveAs[*syntax.Dict](rawSub); err == nil {
			sub = d.Clone().(*syntax.Dict)
		}
	}
	if sub == nil {
		sub = syntax.NewDict()
	}

	var chosen syntax.Name
	for i := 1; ; i++ {
		cand := syntax.Name(fmt.Sprintf("%s%d", prefix, i))
		if !sub.Has(cand) {
			chosen = cand
			break
		}
	}
	sub.Set(chosen, ref)
	res.Set(category, sub)
	cp.Set("Resources", res)
	p.doc.store.Set(p.ref.Num, cp)
	return chosen, nil
}

func embedJPEG(store *syntax.Store, data []byte) (syntax.IndirectRef, error) {
	w, h, comps, err := parseJPEGHeader(data)
	if err != nil {
		return syntax.IndirectRef{}, err
	}
	var cs syntax.Name
	switch comps {
	case 1:
		cs = "DeviceGray"
	case 3:
		cs = "DeviceRGB"
	case 4:
		cs = "DeviceCMYK"
	default:
		return syntax.IndirectRef{}, fmt.Errorf("pdf: unsupported JPEG component count %d", comps)
	}
	d := syntax.NewDict()
	d.Set("Type", syntax.Name("XObject"))
	d.Set("Subtype", syntax.Name("Image"))
	d.Set("Width", syntax.Int(w))
	d.Set("Height", syntax.Int(h))
	d.Set("ColorSpace", cs)
	d.Set("BitsPerComponent", syntax.Int(8))
	d.Set("Filter", syntax.Name("DCTDecode"))
	return store.Alloc(syntax.NewStream(d, data)), nil
}

func parseJPEGHeader(data []byte) (width, height, components int, err error) {
	if len(data) < 4 || data[0] != 0xFF || data[1] != 0xD8 {
		return 0, 0, 0, errors.New("pdf: invalid JPEG SOI marker")
	}
	i := 2
	for i+4 < len(data) {
		if data[i] != 0xFF {
			return 0, 0, 0, errors.New("pdf: malformed JPEG marker")
		}
		for i < len(data) && data[i] == 0xFF {
			i++
		}
		if i >= len(data) {
			break
		}
		marker := data[i]
		i++
		if marker == 0xD9 || marker == 0xDA {
			break
		}
		if i+2 > len(data) {
			break
		}
		segLen := int(binary.BigEndian.Uint16(data[i : i+2]))
		if segLen < 2 || i+segLen > len(data) {
			return 0, 0, 0, errors.New("pdf: truncated JPEG segment")
		}
		// SOF0..SOF3, SOF5..SOF7, SOF9..SOF11, SOF13..SOF15
		if (marker >= 0xC0 && marker <= 0xC3) ||
			(marker >= 0xC5 && marker <= 0xC7) ||
			(marker >= 0xC9 && marker <= 0xCB) ||
			(marker >= 0xCD && marker <= 0xCF) {
			if segLen < 8 {
				return 0, 0, 0, errors.New("pdf: truncated JPEG SOF segment")
			}
			height = int(binary.BigEndian.Uint16(data[i+3 : i+5]))
			width = int(binary.BigEndian.Uint16(data[i+5 : i+7]))
			components = int(data[i+7])
			if width <= 0 || height <= 0 {
				return 0, 0, 0, errors.New("pdf: zero JPEG dimensions")
			}
			return width, height, components, nil
		}
		i += segLen
	}
	return 0, 0, 0, errors.New("pdf: JPEG SOF marker not found")
}

func embedDecodedImage(store *syntax.Store, data []byte) (syntax.IndirectRef, error) {
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return syntax.IndirectRef{}, fmt.Errorf("pdf: decode image: %w", err)
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= 0 || h <= 0 {
		return syntax.IndirectRef{}, errors.New("pdf: empty image")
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

	rgbFlated, err := syntax.EncodeFlate(rgb)
	if err != nil {
		return syntax.IndirectRef{}, err
	}

	d := syntax.NewDict()
	d.Set("Type", syntax.Name("XObject"))
	d.Set("Subtype", syntax.Name("Image"))
	d.Set("Width", syntax.Int(w))
	d.Set("Height", syntax.Int(h))
	d.Set("ColorSpace", syntax.Name("DeviceRGB"))
	d.Set("BitsPerComponent", syntax.Int(8))
	d.Set("Filter", syntax.Name("FlateDecode"))

	if hasAlpha {
		aFlated, err := syntax.EncodeFlate(alpha)
		if err != nil {
			return syntax.IndirectRef{}, err
		}
		smDict := syntax.NewDict()
		smDict.Set("Type", syntax.Name("XObject"))
		smDict.Set("Subtype", syntax.Name("Image"))
		smDict.Set("Width", syntax.Int(w))
		smDict.Set("Height", syntax.Int(h))
		smDict.Set("ColorSpace", syntax.Name("DeviceGray"))
		smDict.Set("BitsPerComponent", syntax.Int(8))
		smDict.Set("Filter", syntax.Name("FlateDecode"))
		d.Set("SMask", store.Alloc(syntax.NewStream(smDict, aFlated)))
	}
	return store.Alloc(syntax.NewStream(d, rgbFlated)), nil
}
