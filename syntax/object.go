// Package syntax implements the ISO 32000-2 (PDF 2.0 / 1.7) low-level object
// model, lexer, parser, stream filters, cross-reference tables/streams, object
// streams, and full/incremental serializers.
package syntax

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Object is any PDF syntax object per ISO 32000-2 §7.3.
type Object interface {
	pdfObject()
	Encode(buf *bytes.Buffer)
	Clone() Object
}

// Raw emits verbatim PDF bytes (used for fixed-width placeholders such as /ByteRange).
type Raw string

func (Raw) pdfObject()               {}
func (r Raw) Encode(buf *bytes.Buffer) { buf.WriteString(string(r)) }
func (r Raw) Clone() Object          { return r }

// Null represents the PDF null object (§7.3.9).
type Null struct{}

func (Null) pdfObject()               {}
func (Null) Encode(buf *bytes.Buffer) { buf.WriteString("null") }
func (Null) Clone() Object            { return Null{} }

// Bool represents a PDF boolean object (§7.3.2).
type Bool bool

func (Bool) pdfObject() {}
func (b Bool) Encode(buf *bytes.Buffer) {
	if b {
		buf.WriteString("true")
	} else {
		buf.WriteString("false")
	}
}
func (b Bool) Clone() Object { return b }

// Int represents a PDF integer object (§7.3.3).
type Int int64

func (Int) pdfObject()               {}
func (n Int) Encode(buf *bytes.Buffer) { buf.WriteString(strconv.FormatInt(int64(n), 10)) }
func (n Int) Clone() Object          { return n }

// Real represents a PDF real numeric object (§7.3.3).
type Real float64

func (Real) pdfObject() {}
func (r Real) Encode(buf *bytes.Buffer) {
	f := float64(r)
	if math.IsNaN(f) || math.IsInf(f, 0) {
		buf.WriteByte('0')
		return
	}
	s := strconv.FormatFloat(f, 'f', -1, 64)
	buf.WriteString(s)
}
func (r Real) Clone() Object { return r }

// Number extracts a numeric value from either an Int or Real object.
func Number(obj Object) (float64, bool) {
	switch v := obj.(type) {
	case Int:
		return float64(v), true
	case Real:
		return float64(v), true
	default:
		return 0, false
	}
}

// Name represents a PDF name object without the leading '/' (§7.3.5).
type Name string

func (Name) pdfObject() {}
func (n Name) Encode(buf *bytes.Buffer) {
	buf.WriteByte('/')
	for i := 0; i < len(n); i++ {
		c := n[i]
		if c < 0x21 || c > 0x7e || c == '#' || isDelimiter(c) {
			fmt.Fprintf(buf, "#%02X", c)
		} else {
			buf.WriteByte(c)
		}
	}
}
func (n Name) Clone() Object { return n }

// String represents a PDF literal or hexadecimal byte string (§7.3.4).
type String struct {
	Bytes []byte
	Hex   bool
}

// NewLiteralString constructs a literal PDF string.
func NewLiteralString(b []byte) String {
	return String{Bytes: bytes.Clone(b)}
}

// NewHexString constructs a hexadecimal PDF string.
func NewHexString(b []byte) String {
	return String{Bytes: bytes.Clone(b), Hex: true}
}

func (String) pdfObject() {}

func (s String) Encode(buf *bytes.Buffer) {
	if s.Hex {
		buf.WriteByte('<')
		enc := make([]byte, hex.EncodedLen(len(s.Bytes)))
		hex.Encode(enc, s.Bytes)
		for i := range enc {
			if enc[i] >= 'a' && enc[i] <= 'f' {
				enc[i] -= 'a' - 'A'
			}
		}
		buf.Write(enc)
		buf.WriteByte('>')
		return
	}
	buf.WriteByte('(')
	for _, c := range s.Bytes {
		switch c {
		case '(', ')', '\\':
			buf.WriteByte('\\')
			buf.WriteByte(c)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		default:
			if c < 0x20 || c > 0x7e {
				fmt.Fprintf(buf, "\\%03o", c)
			} else {
				buf.WriteByte(c)
			}
		}
	}
	buf.WriteByte(')')
}

func (s String) Clone() Object {
	return String{Bytes: bytes.Clone(s.Bytes), Hex: s.Hex}
}

// Text decodes s as a PDF text string (UTF-8 BOM, UTF-16BE BOM, or PDFDocEncoding).
func (s String) Text() string {
	return DecodeTextString(s.Bytes)
}

// IndirectRef represents a PDF indirect reference `Num Gen R` (§7.3.10).
type IndirectRef struct {
	Num int
	Gen int
}

func (IndirectRef) pdfObject() {}
func (r IndirectRef) Encode(buf *bytes.Buffer) {
	buf.WriteString(strconv.Itoa(r.Num))
	buf.WriteByte(' ')
	buf.WriteString(strconv.Itoa(r.Gen))
	buf.WriteString(" R")
}
func (r IndirectRef) Clone() Object { return r }

// Array represents an ordered PDF array object (§7.3.6).
type Array struct {
	Items []Object
}

// NewArray constructs a PDF Array containing items.
func NewArray(items ...Object) *Array {
	return &Array{Items: slices.Clone(items)}
}

func (*Array) pdfObject() {}

func (a *Array) Len() int {
	if a == nil {
		return 0
	}
	return len(a.Items)
}

func (a *Array) Append(items ...Object) {
	a.Items = append(a.Items, items...)
}

// AtAs returns element i of a asserted to concrete PDF object type T.
// Uses Go 1.27 generic methods for concise, type-safe PDF traversal.
func (a *Array) AtAs[T Object](i int) (T, bool) {
	var zero T
	if a == nil || i < 0 || i >= len(a.Items) {
		return zero, false
	}
	v, ok := a.Items[i].(T)
	return v, ok
}

func (a *Array) Encode(buf *bytes.Buffer) {
	buf.WriteByte('[')
	for i, item := range a.Items {
		if i > 0 {
			buf.WriteByte(' ')
		}
		if item == nil {
			buf.WriteString("null")
		} else {
			item.Encode(buf)
		}
	}
	buf.WriteByte(']')
}

func (a *Array) Clone() Object {
	if a == nil {
		return (*Array)(nil)
	}
	out := make([]Object, len(a.Items))
	for i, it := range a.Items {
		if it != nil {
			out[i] = it.Clone()
		}
	}
	return &Array{Items: out}
}

// Dict represents an ordered PDF dictionary object (§7.3.7).
type Dict struct {
	order []Name
	vals  map[Name]Object
}

// NewDict constructs an empty PDF Dict.
func NewDict() *Dict {
	return &Dict{vals: make(map[Name]Object)}
}

func (*Dict) pdfObject() {}

// Len returns the number of entries in d.
func (d *Dict) Len() int {
	if d == nil {
		return 0
	}
	return len(d.order)
}

// Get returns the value stored for key and whether it exists.
func (d *Dict) Get(key Name) (Object, bool) {
	if d == nil || d.vals == nil {
		return nil, false
	}
	v, ok := d.vals[key]
	return v, ok
}

// GetAs retrieves key from d and asserts it as concrete PDF object type T.
// Uses Go 1.27 generic methods to eliminate repetitive type-assertion boilerplate.
func (d *Dict) GetAs[T Object](key Name) (T, bool) {
	var zero T
	if d == nil || d.vals == nil {
		return zero, false
	}
	raw, ok := d.vals[key]
	if !ok || raw == nil {
		return zero, false
	}
	v, ok := raw.(T)
	return v, ok
}

// Has reports whether key is present in d.
func (d *Dict) Has(key Name) bool {
	if d == nil || d.vals == nil {
		return false
	}
	_, ok := d.vals[key]
	return ok
}

// Set inserts or replaces key with val. Setting val to nil removes key.
func (d *Dict) Set(key Name, val Object) {
	if val == nil {
		d.Delete(key)
		return
	}
	if d.vals == nil {
		d.vals = make(map[Name]Object)
	}
	if _, exists := d.vals[key]; !exists {
		d.order = append(d.order, key)
	}
	d.vals[key] = val
}

// Delete removes key from d.
func (d *Dict) Delete(key Name) {
	if d == nil || d.vals == nil {
		return
	}
	if _, exists := d.vals[key]; !exists {
		return
	}
	delete(d.vals, key)
	d.order = slices.DeleteFunc(d.order, func(k Name) bool { return k == key })
}

// Keys returns the dictionary keys in deterministic insertion order.
func (d *Dict) Keys() []Name {
	if d == nil {
		return nil
	}
	return slices.Clone(d.order)
}

func (d *Dict) Encode(buf *bytes.Buffer) {
	buf.WriteString("<<")
	if d != nil {
		for _, k := range d.order {
			v := d.vals[k]
			if v == nil {
				continue
			}
			buf.WriteByte(' ')
			k.Encode(buf)
			buf.WriteByte(' ')
			v.Encode(buf)
		}
	}
	buf.WriteString(" >>")
}

func (d *Dict) Clone() Object {
	if d == nil {
		return (*Dict)(nil)
	}
	out := &Dict{
		order: slices.Clone(d.order),
		vals:  make(map[Name]Object, len(d.vals)),
	}
	for k, v := range d.vals {
		if v != nil {
			out.vals[k] = v.Clone()
		}
	}
	return out
}

// Stream represents a PDF stream object (§7.3.8).
type Stream struct {
	Dict *Dict
	Data []byte
}

// NewStream constructs a PDF Stream with its /Length set to len(data).
func NewStream(dict *Dict, data []byte) *Stream {
	if dict == nil {
		dict = NewDict()
	}
	dict.Set("Length", Int(len(data)))
	return &Stream{Dict: dict, Data: bytes.Clone(data)}
}

func (*Stream) pdfObject() {}

func (s *Stream) Encode(buf *bytes.Buffer) {
	d := s.Dict
	if d == nil {
		d = NewDict()
	} else {
		d = d.Clone().(*Dict)
	}
	d.Set("Length", Int(len(s.Data)))
	d.Encode(buf)
	buf.WriteString("\nstream\n")
	buf.Write(s.Data)
	buf.WriteString("\nendstream")
}

func (s *Stream) Clone() Object {
	if s == nil {
		return (*Stream)(nil)
	}
	var d *Dict
	if s.Dict != nil {
		d = s.Dict.Clone().(*Dict)
	}
	return &Stream{Dict: d, Data: bytes.Clone(s.Data)}
}

// EncodeTextString encodes s as a PDF text string (ASCII PDFDocEncoding if
// purely 7-bit printable ASCII, otherwise UTF-16BE with BOM per ISO 32000-2 §7.9.2.2).
func EncodeTextString(s string) String {
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			ascii = false
			break
		}
	}
	if ascii {
		return NewLiteralString([]byte(s))
	}
	u16 := utf16.Encode([]rune(s))
	out := make([]byte, 2+2*len(u16))
	out[0], out[1] = 0xFE, 0xFF
	for i, unit := range u16 {
		binary.BigEndian.PutUint16(out[2+2*i:], unit)
	}
	return NewLiteralString(out)
}

// DecodeTextString decodes a PDF text string (UTF-8 BOM, UTF-16BE BOM, or PDFDocEncoding).
func DecodeTextString(b []byte) string {
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		return string(b[3:])
	}
	if len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF {
		raw := b[2:]
		if len(raw)%2 == 1 {
			raw = raw[:len(raw)-1]
		}
		u16 := make([]uint16, len(raw)/2)
		for i := range u16 {
			u16[i] = binary.BigEndian.Uint16(raw[2*i:])
		}
		return string(utf16.Decode(u16))
	}
	if utf8.Valid(b) {
		return string(b)
	}
	// Fallback: Latin-1 / PDFDocEncoding byte-to-rune map.
	var sb strings.Builder
	sb.Grow(len(b))
	for _, c := range b {
		sb.WriteRune(rune(c))
	}
	return sb.String()
}

func isWhitespace(c byte) bool {
	switch c {
	case 0x00, 0x09, 0x0A, 0x0C, 0x0D, 0x20:
		return true
	default:
		return false
	}
}

func isDelimiter(c byte) bool {
	switch c {
	case '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	default:
		return false
	}
}
