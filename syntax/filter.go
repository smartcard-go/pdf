package syntax

import (
	"bytes"
	"compress/zlib"
	"encoding/ascii85"
	"errors"
	"fmt"
	"io"
)

const maxDecodedStreamSize = 128 << 20 // 128 MiB decompression bomb guard

// EncodeFlate compresses data using zlib (PDF FlateDecode).
func EncodeFlate(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// DecodeStream decodes s.Data through its /Filter pipeline (and /DecodeParms).
// If resolve is non-nil, indirect references inside /Filter or /DecodeParms are resolved.
func DecodeStream(s *Stream, resolve func(Object) (Object, error)) ([]byte, error) {
	if s == nil {
		return nil, errors.New("syntax: nil stream")
	}
	res := func(o Object) Object {
		if resolve != nil {
			if r, err := resolve(o); err == nil {
				return r
			}
		}
		return o
	}

	rawFilter, ok := s.Dict.Get("Filter")
	if !ok {
		return bytes.Clone(s.Data), nil
	}
	rawFilter = res(rawFilter)

	var filters []Name
	switch f := rawFilter.(type) {
	case Name:
		filters = []Name{f}
	case *Array:
		for _, item := range f.Items {
			if n, ok := res(item).(Name); ok {
				filters = append(filters, n)
			}
		}
	default:
		return nil, fmt.Errorf("syntax: unsupported /Filter type %T", rawFilter)
	}

	var parmsList []*Dict
	if rawParms, ok := s.Dict.Get("DecodeParms"); ok {
		rawParms = res(rawParms)
		switch p := rawParms.(type) {
		case *Dict:
			parmsList = []*Dict{p}
		case *Array:
			for _, item := range p.Items {
				if d, ok := res(item).(*Dict); ok {
					parmsList = append(parmsList, d)
				} else {
					parmsList = append(parmsList, nil)
				}
			}
		}
	}

	data := s.Data
	for i, name := range filters {
		var parms *Dict
		if i < len(parmsList) {
			parms = parmsList[i]
		}
		var err error
		data, err = applyFilter(name, data, parms)
		if err != nil {
			return nil, fmt.Errorf("syntax: filter %s: %w", name, err)
		}
	}
	return data, nil
}

func applyFilter(name Name, data []byte, parms *Dict) ([]byte, error) {
	switch name {
	case "FlateDecode", "Fl":
		zr, err := zlib.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		defer func() { _ = zr.Close() }()
		out, err := io.ReadAll(io.LimitReader(zr, maxDecodedStreamSize+1))
		if err != nil {
			return nil, err
		}
		if len(out) > maxDecodedStreamSize {
			return nil, errors.New("decoded stream exceeds 128 MiB safety limit")
		}
		return applyPredictor(out, parms)

	case "ASCIIHexDecode", "AHx":
		return decodeASCIIHex(data)

	case "ASCII85Decode", "A85":
		return decodeASCII85(data)

	case "RunLengthDecode", "RL":
		return decodeRunLength(data)

	case "Crypt":
		// Decryption is performed by SecurityHandler before filters run.
		return bytes.Clone(data), nil

	default:
		return nil, fmt.Errorf("unsupported stream filter %q", name)
	}
}

func applyPredictor(data []byte, parms *Dict) ([]byte, error) {
	if parms == nil {
		return data, nil
	}
	predObj, ok := parms.GetAs[Int]("Predictor")
	if !ok || predObj <= 1 {
		return data, nil
	}
	pred := int(predObj)

	colors := 1
	if v, ok := parms.GetAs[Int]("Colors"); ok && v > 0 {
		colors = int(v)
	}
	bpc := 8
	if v, ok := parms.GetAs[Int]("BitsPerComponent"); ok && v > 0 {
		bpc = int(v)
	}
	columns := 1
	if v, ok := parms.GetAs[Int]("Columns"); ok && v > 0 {
		columns = int(v)
	}

	bpp := (colors*bpc + 7) / 8
	rowBytes := (columns*colors*bpc + 7) / 8
	if rowBytes <= 0 {
		return nil, errors.New("invalid predictor row width")
	}

	if pred == 2 {
		// TIFF Predictor 2 (horizontal differencing, 8-bit components).
		if bpc != 8 {
			return nil, fmt.Errorf("unsupported TIFF predictor BitsPerComponent %d", bpc)
		}
		out := bytes.Clone(data)
		for row := 0; row+rowBytes <= len(out); row += rowBytes {
			for i := bpp; i < rowBytes; i++ {
				out[row+i] += out[row+i-bpp]
			}
		}
		return out, nil
	}

	if pred >= 10 && pred <= 15 {
		// PNG predictors (RFC 2083): each scanline starts with a 1-byte filter type.
		stride := rowBytes + 1
		if len(data)%stride != 0 {
			// Tolerate trailing zero padding if partial final row is empty.
			if len(data) < stride {
				return nil, fmt.Errorf("PNG predictor data length %d shorter than stride %d", len(data), stride)
			}
		}
		rows := len(data) / stride
		out := make([]byte, 0, rows*rowBytes)
		prev := make([]byte, rowBytes)
		cur := make([]byte, rowBytes)

		for r := 0; r < rows; r++ {
			off := r * stride
			filterType := data[off]
			src := data[off+1 : off+stride]
			switch filterType {
			case 0: // None
				copy(cur, src)
			case 1: // Sub
				for i := 0; i < rowBytes; i++ {
					var left byte
					if i >= bpp {
						left = cur[i-bpp]
					}
					cur[i] = src[i] + left
				}
			case 2: // Up
				for i := 0; i < rowBytes; i++ {
					cur[i] = src[i] + prev[i]
				}
			case 3: // Average
				for i := 0; i < rowBytes; i++ {
					var left int
					if i >= bpp {
						left = int(cur[i-bpp])
					}
					cur[i] = byte(int(src[i]) + (left+int(prev[i]))/2)
				}
			case 4: // Paeth
				for i := 0; i < rowBytes; i++ {
					var left, upLeft byte
					if i >= bpp {
						left = cur[i-bpp]
						upLeft = prev[i-bpp]
					}
					cur[i] = src[i] + paeth(left, prev[i], upLeft)
				}
			default:
				return nil, fmt.Errorf("unknown PNG filter byte %d on row %d", filterType, r)
			}
			out = append(out, cur...)
			copy(prev, cur)
		}
		return out, nil
	}

	return nil, fmt.Errorf("unsupported predictor %d", pred)
}

func paeth(a, b, c byte) byte {
	ia, ib, ic := int(a), int(b), int(c)
	p := ia + ib - ic
	pa := absInt(p - ia)
	pb := absInt(p - ib)
	pc := absInt(p - ic)
	switch {
	case pa <= pb && pa <= pc:
		return a
	case pb <= pc:
		return b
	default:
		return c
	}
}

func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func decodeASCIIHex(data []byte) ([]byte, error) {
	var nibbles []byte
	for _, c := range data {
		if c == '>' {
			break
		}
		if isWhitespace(c) {
			continue
		}
		v, ok := hexNibble(c)
		if !ok {
			return nil, fmt.Errorf("invalid ASCIIHex byte 0x%02x", c)
		}
		nibbles = append(nibbles, v)
	}
	if len(nibbles)%2 == 1 {
		nibbles = append(nibbles, 0)
	}
	out := make([]byte, len(nibbles)/2)
	for i := range out {
		out[i] = (nibbles[2*i] << 4) | nibbles[2*i+1]
	}
	return out, nil
}

func decodeASCII85(data []byte) ([]byte, error) {
	if idx := bytes.Index(data, []byte("~>")); idx >= 0 {
		data = data[:idx]
	}
	dec := ascii85.NewDecoder(bytes.NewReader(data))
	return io.ReadAll(io.LimitReader(dec, maxDecodedStreamSize))
}

func decodeRunLength(data []byte) ([]byte, error) {
	var out bytes.Buffer
	for i := 0; i < len(data); {
		b := data[i]
		i++
		if b == 128 {
			break
		}
		if b < 128 {
			n := int(b) + 1
			if i+n > len(data) {
				return nil, errors.New("truncated RunLengthDecode literal run")
			}
			out.Write(data[i : i+n])
			i += n
		} else {
			if i >= len(data) {
				return nil, errors.New("truncated RunLengthDecode repeat run")
			}
			n := 257 - int(b)
			val := data[i]
			i++
			for k := 0; k < n; k++ {
				out.WriteByte(val)
			}
		}
		if out.Len() > maxDecodedStreamSize {
			return nil, errors.New("RunLengthDecode exceeds safety limit")
		}
	}
	return out.Bytes(), nil
}
