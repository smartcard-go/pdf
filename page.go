package pdf

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/smartcard-go/pdf/syntax"
)

// Page represents a single page inside a Document.
type Page struct {
	doc   *Document
	index int // 0-based
	ref   syntax.IndirectRef
}

// Number returns the 1-based page number.
func (p *Page) Number() int { return p.index + 1 }

// Ref returns the page's indirect object reference.
func (p *Page) Ref() syntax.IndirectRef { return p.ref }

// Dict returns the page dictionary.
func (p *Page) Dict() (*syntax.Dict, error) {
	return p.doc.store.GetObjectAs[*syntax.Dict](p.ref)
}

// PageCount returns the number of pages in d.
func (d *Document) PageCount() int { return len(d.pageRefs) }

// Page returns the 0-based page at index.
func (d *Document) Page(index int) (*Page, error) {
	if index < 0 || index >= len(d.pageRefs) {
		return nil, fmt.Errorf("pdf: page index %d out of range [0..%d)", index, len(d.pageRefs))
	}
	return &Page{doc: d, index: index, ref: d.pageRefs[index]}, nil
}

// Pages returns all pages in document order.
func (d *Document) Pages() ([]*Page, error) {
	out := make([]*Page, len(d.pageRefs))
	for i, ref := range d.pageRefs {
		out[i] = &Page{doc: d, index: i, ref: ref}
	}
	return out, nil
}

func (d *Document) refreshPageTree() error {
	var refs []syntax.IndirectRef
	visited := make(map[int]bool)
	if err := d.walkPages(d.pagesRef, visited, &refs); err != nil {
		return err
	}
	d.pageRefs = refs
	return nil
}

func (d *Document) walkPages(nodeRef syntax.IndirectRef, visited map[int]bool, out *[]syntax.IndirectRef) error {
	if visited[nodeRef.Num] {
		return errors.New("pdf: cycle in /Pages tree")
	}
	visited[nodeRef.Num] = true

	node, err := d.store.GetObjectAs[*syntax.Dict](nodeRef)
	if err != nil {
		return fmt.Errorf("pdf: load page tree node %d: %w", nodeRef.Num, err)
	}
	typ, _ := node.GetAs[syntax.Name]("Type")
	switch typ {
	case "Page":
		*out = append(*out, nodeRef)
		return nil
	case "Pages":
		kids, err := d.store.DictFieldAs[*syntax.Array](node, "Kids")
		if err != nil {
			return fmt.Errorf("pdf: /Pages node %d missing /Kids: %w", nodeRef.Num, err)
		}
		for i := 0; i < kids.Len(); i++ {
			kidRef, ok := kids.AtAs[syntax.IndirectRef](i)
			if !ok {
				continue
			}
			if err := d.walkPages(kidRef, visited, out); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("pdf: unexpected page tree node /Type %q", typ)
	}
}

// AddPage appends a blank page with dimensions width x height (in PDF points)
// and returns the newly created Page.
func (d *Document) AddPage(width, height float64) (*Page, error) {
	if width <= 0 || height <= 0 {
		return nil, fmt.Errorf("pdf: invalid page dimensions %.2fx%.2f", width, height)
	}
	pageDict := syntax.NewDict()
	pageDict.Set("Type", syntax.Name("Page"))
	pageDict.Set("Parent", d.pagesRef)
	pageDict.Set("MediaBox", syntax.NewArray(
		syntax.Int(0), syntax.Int(0),
		syntax.Real(width), syntax.Real(height),
	))
	pageDict.Set("Resources", syntax.NewDict())
	pageRef := d.store.Alloc(pageDict)

	if err := d.rebuildFlatPageTree(append(append([]syntax.IndirectRef(nil), d.pageRefs...), pageRef)); err != nil {
		return nil, err
	}
	return &Page{doc: d, index: len(d.pageRefs) - 1, ref: pageRef}, nil
}

// DeletePage removes the 0-based page at index from the document.
func (d *Document) DeletePage(index int) error {
	if index < 0 || index >= len(d.pageRefs) {
		return fmt.Errorf("pdf: page index %d out of range [0..%d)", index, len(d.pageRefs))
	}
	next := make([]syntax.IndirectRef, 0, len(d.pageRefs)-1)
	next = append(next, d.pageRefs[:index]...)
	next = append(next, d.pageRefs[index+1:]...)
	return d.rebuildFlatPageTree(next)
}

func (d *Document) rebuildFlatPageTree(refs []syntax.IndirectRef) error {
	kids := syntax.NewArray()
	for _, r := range refs {
		kids.Append(r)
		// Ensure /Parent points to root /Pages node for clean flat tree.
		if pd, err := d.store.GetObjectAs[*syntax.Dict](r); err == nil {
			pc := pd.Clone().(*syntax.Dict)
			pc.Set("Parent", d.pagesRef)
			d.store.Set(r.Num, pc)
		}
	}
	pagesDict := syntax.NewDict()
	pagesDict.Set("Type", syntax.Name("Pages"))
	pagesDict.Set("Kids", kids)
	pagesDict.Set("Count", syntax.Int(len(refs)))
	d.store.Set(d.pagesRef.Num, pagesDict)
	d.pageRefs = refs
	return nil
}

// MediaBox returns the page's [llx lly urx ury] MediaBox (inheriting from /Parent if needed).
func (p *Page) MediaBox() ([4]float64, error) {
	return p.inheritedBox("MediaBox")
}

// SetMediaBox sets the page's /MediaBox rectangle [llx lly urx ury].
func (p *Page) SetMediaBox(box [4]float64) error {
	dict, err := p.Dict()
	if err != nil {
		return err
	}
	cp := dict.Clone().(*syntax.Dict)
	cp.Set("MediaBox", syntax.NewArray(
		syntax.Real(box[0]), syntax.Real(box[1]),
		syntax.Real(box[2]), syntax.Real(box[3]),
	))
	p.doc.store.Set(p.ref.Num, cp)
	return nil
}

// Rotation returns the page's /Rotate angle in degrees (0, 90, 180, or 270).
func (p *Page) Rotation() int {
	curRef := p.ref
	for depth := 0; depth < 16; depth++ {
		dict, err := p.doc.store.GetObjectAs[*syntax.Dict](curRef)
		if err != nil {
			return 0
		}
		if rot, ok := dict.GetAs[syntax.Int]("Rotate"); ok {
			return int(rot)
		}
		parent, ok := dict.GetAs[syntax.IndirectRef]("Parent")
		if !ok {
			break
		}
		curRef = parent
	}
	return 0
}

// SetRotation sets the page's /Rotate angle (must be a multiple of 90).
func (p *Page) SetRotation(degrees int) error {
	if degrees%90 != 0 {
		return fmt.Errorf("pdf: rotation must be a multiple of 90 degrees, got %d", degrees)
	}
	degrees = ((degrees % 360) + 360) % 360
	dict, err := p.Dict()
	if err != nil {
		return err
	}
	cp := dict.Clone().(*syntax.Dict)
	cp.Set("Rotate", syntax.Int(degrees))
	p.doc.store.Set(p.ref.Num, cp)
	return nil
}

func (p *Page) inheritedBox(key syntax.Name) ([4]float64, error) {
	curRef := p.ref
	for depth := 0; depth < 16; depth++ {
		dict, err := p.doc.store.GetObjectAs[*syntax.Dict](curRef)
		if err != nil {
			return [4]float64{}, err
		}
		if dict.Has(key) {
			arr, err := p.doc.store.DictFieldAs[*syntax.Array](dict, key)
			if err != nil || arr.Len() != 4 {
				return [4]float64{}, fmt.Errorf("pdf: invalid /%s array", key)
			}
			var box [4]float64
			for i := 0; i < 4; i++ {
				n, ok := syntax.Number(arr.Items[i])
				if !ok {
					return [4]float64{}, fmt.Errorf("pdf: non-numeric /%s[%d]", key, i)
				}
				box[i] = n
			}
			return box, nil
		}
		parent, ok := dict.GetAs[syntax.IndirectRef]("Parent")
		if !ok {
			break
		}
		curRef = parent
	}
	return [4]float64{}, fmt.Errorf("pdf: page %d missing /%s", p.Number(), key)
}

// ContentBytes returns the concatenated, filter-decoded content stream bytes for p.
func (p *Page) ContentBytes() ([]byte, error) {
	dict, err := p.Dict()
	if err != nil {
		return nil, err
	}
	raw, ok := dict.Get("Contents")
	if !ok {
		return nil, nil
	}
	resolved, err := p.doc.store.Resolve(raw)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	switch v := resolved.(type) {
	case *syntax.Stream:
		dec, err := syntax.DecodeStream(v, p.doc.store.Resolve)
		if err != nil {
			return nil, err
		}
		out.Write(dec)
	case *syntax.Array:
		for i := 0; i < v.Len(); i++ {
			stm, err := p.doc.store.ResolveAs[*syntax.Stream](v.Items[i])
			if err != nil {
				return nil, err
			}
			dec, err := syntax.DecodeStream(stm, p.doc.store.Resolve)
			if err != nil {
				return nil, err
			}
			if out.Len() > 0 {
				out.WriteByte('\n')
			}
			out.Write(dec)
		}
	default:
		return nil, fmt.Errorf("pdf: unsupported /Contents type %T", resolved)
	}
	return out.Bytes(), nil
}

// AppendContent appends raw PDF content stream operators to p (Flate-compressed).
func (p *Page) AppendContent(ops []byte) error {
	existing, err := p.ContentBytes()
	if err != nil {
		return err
	}
	var combined bytes.Buffer
	combined.Write(existing)
	if combined.Len() > 0 && combined.Bytes()[combined.Len()-1] != '\n' {
		combined.WriteByte('\n')
	}
	combined.Write(ops)

	compressed, err := syntax.EncodeFlate(combined.Bytes())
	if err != nil {
		return err
	}
	stmDict := syntax.NewDict()
	stmDict.Set("Filter", syntax.Name("FlateDecode"))
	stmRef := p.doc.store.Alloc(syntax.NewStream(stmDict, compressed))

	dict, err := p.Dict()
	if err != nil {
		return err
	}
	cp := dict.Clone().(*syntax.Dict)
	cp.Set("Contents", stmRef)
	p.doc.store.Set(p.ref.Num, cp)
	return nil
}

// DrawText draws text on p at (x, y) in standard Type1 Helvetica (WinAnsiEncoding)
// at fontSize points. Supports ASCII and Western European / Nordic characters
// (e.g. åäöÅÄÖéü€—–).
func (p *Page) DrawText(fontSize, x, y float64, text string) error {
	if err := p.ensureStandardFont("F1", "Helvetica"); err != nil {
		return err
	}
	var ops bytes.Buffer
	fmt.Fprintf(&ops, "BT\n/F1 %.2f Tf\n1 0 0 1 %.2f %.2f Tm\n", fontSize, x, y)
	syntax.NewLiteralString(encodeWinAnsi(text)).Encode(&ops)
	ops.WriteString(" Tj\nET\n")
	return p.AppendContent(ops.Bytes())
}

func (p *Page) ensureStandardFont(alias syntax.Name, baseFont syntax.Name) error {
	dict, err := p.Dict()
	if err != nil {
		return err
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

	var fonts *syntax.Dict
	if rawFont, ok := res.Get("Font"); ok {
		if f, err := p.doc.store.ResolveAs[*syntax.Dict](rawFont); err == nil {
			fonts = f.Clone().(*syntax.Dict)
		}
	}
	if fonts == nil {
		fonts = syntax.NewDict()
	}
	if !fonts.Has(alias) {
		fontDict := syntax.NewDict()
		fontDict.Set("Type", syntax.Name("Font"))
		fontDict.Set("Subtype", syntax.Name("Type1"))
		fontDict.Set("BaseFont", baseFont)
		fontDict.Set("Encoding", syntax.Name("WinAnsiEncoding"))
		fontRef := p.doc.store.Alloc(fontDict)
		fonts.Set(alias, fontRef)
		res.Set("Font", fonts)
		cp.Set("Resources", res)
		p.doc.store.Set(p.ref.Num, cp)
	}
	return nil
}

// ExtractText extracts text drawn by standard PDF text operators (Tj, TJ, ', ") on p.
func (p *Page) ExtractText() (string, error) {
	raw, err := p.ContentBytes()
	if err != nil {
		return "", err
	}
	return extractTextFromContent(raw), nil
}

// ExtractText returns the extracted text across all pages of d separated by form feeds / newlines.
func (d *Document) ExtractText() (string, error) {
	pages, err := d.Pages()
	if err != nil {
		return "", err
	}
	var parts []string
	for _, p := range pages {
		txt, err := p.ExtractText()
		if err != nil {
			return "", err
		}
		parts = append(parts, txt)
	}
	return strings.Join(parts, "\n\n"), nil
}

// Merge appends copies of all pages from others into d.
func (d *Document) Merge(others ...*Document) error {
	for _, src := range others {
		if src == nil {
			continue
		}
		for _, srcPageRef := range src.pageRefs {
			if err := d.importPageFrom(src, srcPageRef); err != nil {
				return err
			}
		}
	}
	return nil
}

// ExtractPages builds a new Document containing copies of the specified 0-based page indices.
func (d *Document) ExtractPages(indices ...int) (*Document, error) {
	out := New()
	if meta, err := d.Metadata(); err == nil {
		_ = out.SetMetadata(meta)
	}
	for _, idx := range indices {
		if idx < 0 || idx >= len(d.pageRefs) {
			return nil, fmt.Errorf("pdf: page index %d out of range [0..%d)", idx, len(d.pageRefs))
		}
		if err := out.importPageFrom(d, d.pageRefs[idx]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (d *Document) importPageFrom(src *Document, srcPageRef syntax.IndirectRef) error {
	srcDict, err := src.store.GetObjectAs[*syntax.Dict](srcPageRef)
	if err != nil {
		return err
	}
	srcPage := &Page{doc: src, ref: srcPageRef}
	box, err := srcPage.MediaBox()
	if err != nil {
		box = [4]float64{0, 0, PageSizeLetter[0], PageSizeLetter[1]}
	}
	refMap := make(map[int]syntax.IndirectRef)
	newPageDict := syntax.NewDict()
	newPageDict.Set("Type", syntax.Name("Page"))
	newPageDict.Set("Parent", d.pagesRef)
	newPageDict.Set("MediaBox", syntax.NewArray(
		syntax.Real(box[0]), syntax.Real(box[1]),
		syntax.Real(box[2]), syntax.Real(box[3]),
	))
	if rot := srcPage.Rotation(); rot != 0 {
		newPageDict.Set("Rotate", syntax.Int(rot))
	}
	for _, key := range []syntax.Name{"Resources", "Contents", "CropBox"} {
		if val, ok := srcDict.Get(key); ok {
			cloned, err := cloneObjectBetweenStores(src.store, d.store, val, refMap)
			if err != nil {
				return err
			}
			newPageDict.Set(key, cloned)
		}
	}
	newRef := d.store.Alloc(newPageDict)
	return d.rebuildFlatPageTree(append(append([]syntax.IndirectRef(nil), d.pageRefs...), newRef))
}

func cloneObjectBetweenStores(src, dst *syntax.Store, obj syntax.Object, refMap map[int]syntax.IndirectRef) (syntax.Object, error) {
	switch v := obj.(type) {
	case syntax.IndirectRef:
		if mapped, ok := refMap[v.Num]; ok {
			return mapped, nil
		}
		resolved, err := src.GetObject(v)
		if err != nil {
			return nil, err
		}
		placeholder := dst.Alloc(syntax.Null{})
		refMap[v.Num] = placeholder
		cloned, err := cloneObjectBetweenStores(src, dst, resolved, refMap)
		if err != nil {
			return nil, err
		}
		dst.Set(placeholder.Num, cloned)
		return placeholder, nil
	case *syntax.Array:
		out := syntax.NewArray()
		for _, item := range v.Items {
			c, err := cloneObjectBetweenStores(src, dst, item, refMap)
			if err != nil {
				return nil, err
			}
			out.Append(c)
		}
		return out, nil
	case *syntax.Dict:
		out := syntax.NewDict()
		for _, k := range v.Keys() {
			if k == "Parent" {
				continue
			}
			val, _ := v.Get(k)
			c, err := cloneObjectBetweenStores(src, dst, val, refMap)
			if err != nil {
				return nil, err
			}
			out.Set(k, c)
		}
		return out, nil
	case *syntax.Stream:
		dObj, err := cloneObjectBetweenStores(src, dst, v.Dict, refMap)
		if err != nil {
			return nil, err
		}
		return syntax.NewStream(dObj.(*syntax.Dict), v.Data), nil
	default:
		if obj == nil {
			return syntax.Null{}, nil
		}
		return obj.Clone(), nil
	}
}

// extractTextFromContent scans a decoded PDF content stream and extracts text
// operands of Tj, TJ, ', and " operators.
func extractTextFromContent(data []byte) string {
	var (
		out      strings.Builder
		operands []syntax.Object
	)
	i := 0
	n := len(data)
	for i < n {
		c := data[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == 0 {
			i++
			continue
		}
		if c == '%' {
			for i < n && data[i] != '\n' && data[i] != '\r' {
				i++
			}
			continue
		}
		if c == '(' {
			str, nextIdx := scanContentLiteralString(data, i)
			operands = append(operands, str)
			i = nextIdx
			continue
		}
		if c == '<' && i+1 < n && data[i+1] != '<' {
			str, nextIdx := scanContentHexString(data, i)
			operands = append(operands, str)
			i = nextIdx
			continue
		}
		if c == '[' {
			arr, nextIdx := scanContentArray(data, i)
			operands = append(operands, arr)
			i = nextIdx
			continue
		}
		if c == '<' && i+1 < n && data[i+1] == '<' {
			// Skip inline dict.
			i += 2
			depth := 1
			for i+1 < n && depth > 0 {
				if data[i] == '<' && data[i+1] == '<' {
					depth++
					i += 2
				} else if data[i] == '>' && data[i+1] == '>' {
					depth--
					i += 2
				} else {
					i++
				}
			}
			continue
		}
		if c == '/' {
			start := i + 1
			i++
			for i < n && !isContentDelimOrWS(data[i]) {
				i++
			}
			operands = append(operands, syntax.Name(data[start:i]))
			continue
		}
		start := i
		for i < n && !isContentDelimOrWS(data[i]) {
			i++
		}
		word := string(data[start:i])
		switch word {
		case "Tj", "'", "\"":
			if len(operands) > 0 {
				if s, ok := operands[len(operands)-1].(syntax.String); ok {
					out.WriteString(decodeWinAnsi(s.Bytes))
				}
			}
			if word == "'" || word == "\"" {
				out.WriteByte('\n')
			}
			operands = operands[:0]
		case "TJ":
			if len(operands) > 0 {
				if arr, ok := operands[len(operands)-1].(*syntax.Array); ok {
					for _, item := range arr.Items {
						switch v := item.(type) {
						case syntax.String:
							out.WriteString(decodeWinAnsi(v.Bytes))
						case syntax.Real:
							if float64(v) < -200 {
								out.WriteByte(' ')
							}
						}
					}
				}
			}
			operands = operands[:0]
		case "T*", "ET":
			if out.Len() > 0 && !strings.HasSuffix(out.String(), "\n") {
				out.WriteByte('\n')
			}
			operands = operands[:0]
		case "BT", "Tf", "Td", "TD", "Tm", "TL", "Tc", "Tw", "Tz", "Tr", "Ts",
			"q", "Q", "cm", "re", "f", "S", "B", "W", "n", "rg", "RG", "g", "G", "Do", "gs":
			operands = operands[:0]
		default:
			// Numeric operand (ignored unless inside TJ).
			operands = append(operands, syntax.Name(word))
		}
	}
	return strings.TrimSpace(out.String())
}

// WinAnsiEncoding (Windows-1252) 0x80..0x9F Unicode mapping per ISO 32000-2 Annex D.
var winAnsi80to9F = [32]rune{
	0x20AC, 0x0000, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
	0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x0000, 0x017D, 0x0000,
	0x0000, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
	0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x0000, 0x017E, 0x0178,
}

func encodeWinAnsi(s string) []byte {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		switch {
		case r <= 0x7F:
			out = append(out, byte(r))
		case r >= 0xA0 && r <= 0xFF:
			out = append(out, byte(r))
		default:
			matched := false
			for i, wr := range winAnsi80to9F {
				if wr != 0 && wr == r {
					out = append(out, byte(0x80+i))
					matched = true
					break
				}
			}
			if !matched {
				out = append(out, '?')
			}
		}
	}
	return out
}

func decodeWinAnsi(b []byte) string {
	// If the string starts with a UTF-16BE or UTF-8 BOM, delegate to syntax.String.Text().
	if (len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF) || (len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF) {
		return syntax.NewLiteralString(b).Text()
	}
	var sb strings.Builder
	sb.Grow(len(b))
	for _, c := range b {
		switch {
		case c < 0x80 || c >= 0xA0:
			sb.WriteRune(rune(c))
		default:
			if r := winAnsi80to9F[c-0x80]; r != 0 {
				sb.WriteRune(r)
			} else {
				sb.WriteRune(rune(c))
			}
		}
	}
	return sb.String()
}

func isContentDelimOrWS(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\n', '\f', 0, '(', ')', '<', '>', '[', ']', '{', '}', '/', '%':
		return true
	default:
		return false
	}
}

func scanContentLiteralString(data []byte, start int) (syntax.String, int) {
	i := start + 1
	depth := 1
	var buf bytes.Buffer
	for i < len(data) && depth > 0 {
		c := data[i]
		i++
		switch c {
		case '(':
			depth++
			buf.WriteByte('(')
		case ')':
			depth--
			if depth > 0 {
				buf.WriteByte(')')
			}
		case '\\':
			if i >= len(data) {
				break
			}
			esc := data[i]
			i++
			switch esc {
			case 'n':
				buf.WriteByte('\n')
			case 'r':
				buf.WriteByte('\r')
			case 't':
				buf.WriteByte('\t')
			case '(', ')', '\\':
				buf.WriteByte(esc)
			default:
				if esc >= '0' && esc <= '7' {
					v := int(esc - '0')
					for k := 0; k < 2 && i < len(data) && data[i] >= '0' && data[i] <= '7'; k++ {
						v = v*8 + int(data[i]-'0')
						i++
					}
					buf.WriteByte(byte(v))
				} else {
					buf.WriteByte(esc)
				}
			}
		default:
			buf.WriteByte(c)
		}
	}
	return syntax.NewLiteralString(buf.Bytes()), i
}

func scanContentHexString(data []byte, start int) (syntax.String, int) {
	i := start + 1
	var nibs []byte
	for i < len(data) && data[i] != '>' {
		c := data[i]
		i++
		switch {
		case c >= '0' && c <= '9':
			nibs = append(nibs, c-'0')
		case c >= 'a' && c <= 'f':
			nibs = append(nibs, c-'a'+10)
		case c >= 'A' && c <= 'F':
			nibs = append(nibs, c-'A'+10)
		}
	}
	if i < len(data) && data[i] == '>' {
		i++
	}
	if len(nibs)%2 == 1 {
		nibs = append(nibs, 0)
	}
	out := make([]byte, len(nibs)/2)
	for k := range out {
		out[k] = (nibs[2*k] << 4) | nibs[2*k+1]
	}
	return syntax.NewHexString(out), i
}

func scanContentArray(data []byte, start int) (*syntax.Array, int) {
	i := start + 1
	arr := syntax.NewArray()
	for i < len(data) && data[i] != ']' {
		c := data[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		if c == '(' {
			s, nxt := scanContentLiteralString(data, i)
			arr.Append(s)
			i = nxt
			continue
		}
		if c == '<' {
			s, nxt := scanContentHexString(data, i)
			arr.Append(s)
			i = nxt
			continue
		}
		st := i
		for i < len(data) && !isContentDelimOrWS(data[i]) {
			i++
		}
		var num float64
		if _, err := fmt.Sscanf(string(data[st:i]), "%f", &num); err == nil {
			arr.Append(syntax.Real(num))
		}
	}
	if i < len(data) && data[i] == ']' {
		i++
	}
	return arr, i
}
