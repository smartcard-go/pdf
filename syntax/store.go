package syntax

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Version is a PDF header version (e.g. 1.7 or 2.0).
type Version struct {
	Major int
	Minor int
}

// String formats v as "Major.Minor".
func (v Version) String() string {
	return fmt.Sprintf("%d.%d", v.Major, v.Minor)
}

// XRefEntry locates an indirect object in the source PDF file.
type XRefEntry struct {
	InUse      bool
	Compressed bool  // true if stored inside an /ObjStm (PDF 1.5+ type 2 entry)
	Offset     int64 // byte offset (when !Compressed) or ObjStm object number (when Compressed)
	Gen        int   // generation number (when !Compressed) or index inside ObjStm (when Compressed)
}

// Decryptor is implemented by crypto security handlers to transparently decrypt
// strings and streams when objects are loaded from an encrypted PDF.
type Decryptor interface {
	DecryptString(objNum, gen int, data []byte) ([]byte, error)
	DecryptStream(objNum, gen int, dict *Dict, data []byte) ([]byte, error)
}

// Store holds a parsed PDF's cross-reference table, trailer, raw original bytes
// (for byte-preserving incremental updates), and in-memory object edits.
type Store struct {
	Raw          []byte
	Version      Version
	Trailer      *Dict
	StartXRef    int64
	XRef         map[int]XRefEntry
	EncryptRef   *IndirectRef
	Decryptor    Decryptor
	Modified     map[int]Object
	Deleted      map[int]bool
	NextObjNum   int
	objStmCache  map[int]map[int]Object
	parsedCache  map[int]Object
	decrypting   bool
}

// NewStore creates a fresh, empty PDF object store targeting PDF 1.7.
func NewStore() *Store {
	return &Store{
		Version:     Version{Major: 1, Minor: 7},
		Trailer:     NewDict(),
		XRef:        make(map[int]XRefEntry),
		Modified:    make(map[int]Object),
		Deleted:     make(map[int]bool),
		NextObjNum:  1,
		objStmCache: make(map[int]map[int]Object),
		parsedCache: make(map[int]Object),
	}
}

// Parse reads a PDF byte slice, builds its merged cross-reference table across
// all revisions (/Prev chains, classic xref tables, PDF 1.5+ xref streams, and
// hybrid /XRefStm streams), and returns a Store ready for reading and editing.
func Parse(raw []byte) (*Store, error) {
	hdrOff := bytes.Index(raw[:min(len(raw), 1024)], []byte("%PDF-"))
	if hdrOff < 0 {
		return nil, errors.New("syntax: missing %PDF- header")
	}
	if hdrOff > 0 {
		raw = raw[hdrOff:]
	}
	ver, err := parseHeaderVersion(raw)
	if err != nil {
		return nil, err
	}

	startXRef, err := findStartXRef(raw)
	if err != nil {
		return nil, err
	}

	s := &Store{
		Raw:         bytes.Clone(raw),
		Version:     ver,
		StartXRef:   startXRef,
		XRef:        make(map[int]XRefEntry),
		Modified:    make(map[int]Object),
		Deleted:     make(map[int]bool),
		objStmCache: make(map[int]map[int]Object),
		parsedCache: make(map[int]Object),
	}

	if err := s.loadXRefChain(startXRef); err != nil {
		return nil, err
	}
	if s.Trailer == nil {
		return nil, errors.New("syntax: missing PDF trailer dictionary")
	}

	// Track /Encrypt indirect reference so it is never decrypted per ISO 32000-2 §7.6.1.
	if encRef, ok := s.Trailer.GetAs[IndirectRef]("Encrypt"); ok {
		r := encRef
		s.EncryptRef = &r
	}

	maxNum := 0
	for num := range s.XRef {
		if num > maxNum {
			maxNum = num
		}
	}
	if sz, ok := s.Trailer.GetAs[Int]("Size"); ok && int(sz)-1 > maxNum {
		maxNum = int(sz) - 1
	}
	s.NextObjNum = maxNum + 1

	return s, nil
}

// SetDecryptor attaches a Decryptor and clears cached decrypted objects so
// subsequent reads transparently decrypt strings and streams.
func (s *Store) SetDecryptor(d Decryptor) {
	s.Decryptor = d
	s.parsedCache = make(map[int]Object)
	s.objStmCache = make(map[int]map[int]Object)
}

// Alloc reserves a fresh indirect object number and stores obj in Modified.
func (s *Store) Alloc(obj Object) IndirectRef {
	num := s.NextObjNum
	s.NextObjNum++
	s.Modified[num] = obj
	delete(s.Deleted, num)
	return IndirectRef{Num: num, Gen: 0}
}

// Set replaces indirect object num with obj in the in-memory edit overlay.
func (s *Store) Set(num int, obj Object) {
	if num >= s.NextObjNum {
		s.NextObjNum = num + 1
	}
	s.Modified[num] = obj
	delete(s.Deleted, num)
}

// Delete marks indirect object num as free.
func (s *Store) Delete(num int) {
	delete(s.Modified, num)
	s.Deleted[num] = true
}

// GetObject retrieves indirect object ref (preferring in-memory Modified edits).
func (s *Store) GetObject(ref IndirectRef) (Object, error) {
	if s.Deleted[ref.Num] {
		return Null{}, nil
	}
	if obj, ok := s.Modified[ref.Num]; ok {
		return obj, nil
	}
	if obj, ok := s.parsedCache[ref.Num]; ok {
		return obj, nil
	}
	entry, ok := s.XRef[ref.Num]
	if !ok || !entry.InUse {
		return Null{}, nil
	}

	var (
		obj Object
		err error
	)
	if entry.Compressed {
		obj, err = s.readCompressedObject(int(entry.Offset), ref.Num)
		if err != nil {
			return nil, err
		}
		// Objects inside an ObjStm are already decrypted when the ObjStm itself was decrypted.
		s.parsedCache[ref.Num] = obj
		return obj, nil
	}

	obj, err = s.readIndirectObjectAt(entry.Offset, ref.Num, entry.Gen)
	if err != nil {
		return nil, err
	}
	if s.Decryptor != nil && !s.isEncryptObject(ref.Num) {
		obj, err = s.decryptObject(ref.Num, entry.Gen, obj)
		if err != nil {
			return nil, err
		}
	}
	s.parsedCache[ref.Num] = obj
	return obj, nil
}

// Resolve dereferences obj if it is an IndirectRef (following chained refs up to
// a bounded depth); direct objects are returned unchanged.
func (s *Store) Resolve(obj Object) (Object, error) {
	cur := obj
	for depth := 0; depth < 16; depth++ {
		ref, ok := cur.(IndirectRef)
		if !ok {
			return cur, nil
		}
		next, err := s.GetObject(ref)
		if err != nil {
			return nil, err
		}
		cur = next
	}
	return nil, errors.New("syntax: indirect reference cycle detected")
}

// ResolveAs resolves obj (if IndirectRef) and asserts the result as concrete type T.
// Uses Go 1.27 generic methods for clean, type-safe PDF object access.
func (s *Store) ResolveAs[T Object](obj Object) (T, error) {
	var zero T
	resolved, err := s.Resolve(obj)
	if err != nil {
		return zero, err
	}
	v, ok := resolved.(T)
	if !ok {
		return zero, fmt.Errorf("syntax: expected %T, got %T", zero, resolved)
	}
	return v, nil
}

// GetObjectAs loads indirect object ref and asserts it as concrete type T.
func (s *Store) GetObjectAs[T Object](ref IndirectRef) (T, error) {
	return s.ResolveAs[T](ref)
}

// DictFieldAs looks up key in dict, resolves any IndirectRef, and asserts it as T.
func (s *Store) DictFieldAs[T Object](dict *Dict, key Name) (T, error) {
	var zero T
	if dict == nil {
		return zero, fmt.Errorf("syntax: nil dict looking up /%s", key)
	}
	raw, ok := dict.Get(key)
	if !ok {
		return zero, fmt.Errorf("syntax: missing /%s entry", key)
	}
	return s.ResolveAs[T](raw)
}

func (s *Store) isEncryptObject(num int) bool {
	return s.EncryptRef != nil && s.EncryptRef.Num == num
}

func (s *Store) decryptObject(num, gen int, obj Object) (Object, error) {
	switch v := obj.(type) {
	case String:
		dec, err := s.Decryptor.DecryptString(num, gen, v.Bytes)
		if err != nil {
			return nil, err
		}
		return String{Bytes: dec, Hex: v.Hex}, nil
	case *Array:
		out := make([]Object, len(v.Items))
		for i, item := range v.Items {
			dec, err := s.decryptObject(num, gen, item)
			if err != nil {
				return nil, err
			}
			out[i] = dec
		}
		return &Array{Items: out}, nil
	case *Dict:
		isSig := false
		if typ, ok := v.GetAs[Name]("Type"); ok && typ == "Sig" {
			isSig = true
		}
		out := NewDict()
		for _, k := range v.Keys() {
			val, _ := v.Get(k)
			if isSig && k == "Contents" {
				out.Set(k, val.Clone())
				continue
			}
			dec, err := s.decryptObject(num, gen, val)
			if err != nil {
				return nil, err
			}
			out.Set(k, dec)
		}
		return out, nil
	case *Stream:
		// Cross-reference streams are never encrypted (ISO 32000-2 §7.5.8.2).
		if typ, ok := v.Dict.GetAs[Name]("Type"); ok && typ == "XRef" {
			return v.Clone(), nil
		}
		decDictObj, err := s.decryptObject(num, gen, v.Dict)
		if err != nil {
			return nil, err
		}
		decDict := decDictObj.(*Dict)
		decData, err := s.Decryptor.DecryptStream(num, gen, decDict, v.Data)
		if err != nil {
			return nil, err
		}
		return &Stream{Dict: decDict, Data: decData}, nil
	default:
		return obj, nil
	}
}

func (s *Store) readIndirectObjectAt(offset int64, wantNum, wantGen int) (Object, error) {
	if offset < 0 || offset >= int64(len(s.Raw)) {
		return nil, fmt.Errorf("syntax: object %d %d offset %d out of range", wantNum, wantGen, offset)
	}
	l := newLexer(s.Raw, int(offset))
	tNum, err := l.next()
	if err != nil || tNum.kind != tokInt {
		return nil, fmt.Errorf("syntax: expected object number at %d", offset)
	}
	tGen, err := l.next()
	if err != nil || tGen.kind != tokInt {
		return nil, fmt.Errorf("syntax: expected generation number at %d", offset)
	}
	tObj, err := l.next()
	if err != nil || tObj.kind != tokKeyword || !bytes.Equal(tObj.raw, []byte("obj")) {
		return nil, fmt.Errorf("syntax: expected 'obj' keyword at %d", offset)
	}
	obj, err := l.parseObject()
	if err != nil {
		return nil, fmt.Errorf("syntax: parse object %d %d: %w", tNum.intV, tGen.intV, err)
	}

	// Check if a Dict is immediately followed by `stream`.
	if dict, isDict := obj.(*Dict); isDict {
		nt, err := l.peek()
		if err == nil && nt.kind == tokKeyword && bytes.Equal(nt.raw, []byte("stream")) {
			_, _ = l.next()
			// Per ISO 32000-2 §7.3.8.1, `stream` is followed by CRLF or LF (never CR alone).
			if l.pos < len(l.data) && l.data[l.pos] == '\r' {
				l.pos++
			}
			if l.pos < len(l.data) && l.data[l.pos] == '\n' {
				l.pos++
			}
			streamStart := l.pos
			streamLen, err := s.resolveStreamLength(dict, streamStart)
			if err != nil {
				return nil, fmt.Errorf("syntax: stream %d %d length: %w", tNum.intV, tGen.intV, err)
			}
			if streamStart+streamLen > len(l.data) {
				return nil, fmt.Errorf("syntax: stream %d %d truncated", tNum.intV, tGen.intV)
			}
			return &Stream{
				Dict: dict,
				Data: bytes.Clone(l.data[streamStart : streamStart+streamLen]),
			}, nil
		}
	}
	return obj, nil
}

func (s *Store) resolveStreamLength(dict *Dict, streamStart int) (int, error) {
	if rawLen, ok := dict.Get("Length"); ok {
		switch lv := rawLen.(type) {
		case Int:
			if lv >= 0 && streamStart+int(lv) <= len(s.Raw) {
				return int(lv), nil
			}
		case IndirectRef:
			// Resolve indirect /Length without triggering infinite recursion.
			if entry, exists := s.XRef[lv.Num]; exists && entry.InUse && !entry.Compressed {
				if obj, err := s.readIndirectObjectAt(entry.Offset, lv.Num, entry.Gen); err == nil {
					if n, ok := obj.(Int); ok && n >= 0 && streamStart+int(n) <= len(s.Raw) {
						return int(n), nil
					}
				}
			}
		}
	}
	// Fallback: scan for `endstream`.
	idx := bytes.Index(s.Raw[streamStart:], []byte("endstream"))
	if idx < 0 {
		return 0, errors.New("missing endstream")
	}
	end := idx
	if end > 0 && s.Raw[streamStart+end-1] == '\n' {
		end--
	}
	if end > 0 && s.Raw[streamStart+end-1] == '\r' {
		end--
	}
	return end, nil
}

func (s *Store) readCompressedObject(objStmNum, targetObjNum int) (Object, error) {
	if objs, ok := s.objStmCache[objStmNum]; ok {
		if o, found := objs[targetObjNum]; found {
			return o, nil
		}
		return Null{}, nil
	}
	stmObj, err := s.GetObject(IndirectRef{Num: objStmNum, Gen: 0})
	if err != nil {
		return nil, fmt.Errorf("syntax: load ObjStm %d: %w", objStmNum, err)
	}
	stm, ok := stmObj.(*Stream)
	if !ok {
		return nil, fmt.Errorf("syntax: object %d is not an ObjStm stream", objStmNum)
	}
	nInt, ok := stm.Dict.GetAs[Int]("N")
	if !ok || nInt < 0 {
		return nil, fmt.Errorf("syntax: ObjStm %d missing /N", objStmNum)
	}
	firstInt, ok := stm.Dict.GetAs[Int]("First")
	if !ok || firstInt < 0 {
		return nil, fmt.Errorf("syntax: ObjStm %d missing /First", objStmNum)
	}
	decoded, err := DecodeStream(stm, s.Resolve)
	if err != nil {
		return nil, fmt.Errorf("syntax: decode ObjStm %d: %w", objStmNum, err)
	}
	if int(firstInt) > len(decoded) {
		return nil, fmt.Errorf("syntax: ObjStm %d /First out of bounds", objStmNum)
	}

	headerLex := newLexer(decoded[:firstInt], 0)
	type pair struct {
		num int
		off int
	}
	pairs := make([]pair, 0, int(nInt))
	for i := 0; i < int(nInt); i++ {
		t1, err := headerLex.next()
		if err != nil || t1.kind != tokInt {
			return nil, fmt.Errorf("syntax: ObjStm %d corrupt index header", objStmNum)
		}
		t2, err := headerLex.next()
		if err != nil || t2.kind != tokInt {
			return nil, fmt.Errorf("syntax: ObjStm %d corrupt offset header", objStmNum)
		}
		pairs = append(pairs, pair{num: int(t1.intV), off: int(t2.intV)})
	}

	objs := make(map[int]Object, len(pairs))
	body := decoded[firstInt:]
	for _, p := range pairs {
		if p.off < 0 || p.off >= len(body) {
			return nil, fmt.Errorf("syntax: ObjStm %d object %d offset out of range", objStmNum, p.num)
		}
		o, err := newLexer(body, p.off).parseObject()
		if err != nil {
			return nil, fmt.Errorf("syntax: ObjStm %d parse object %d: %w", objStmNum, p.num, err)
		}
		objs[p.num] = o
	}
	s.objStmCache[objStmNum] = objs
	if o, found := objs[targetObjNum]; found {
		return o, nil
	}
	return Null{}, nil
}

func (s *Store) loadXRefChain(offset int64) error {
	visited := make(map[int64]bool)
	cur := offset
	for cur > 0 {
		if visited[cur] {
			return errors.New("syntax: cycle in /Prev xref chain")
		}
		visited[cur] = true
		trailer, err := s.parseXRefAt(cur)
		if err != nil {
			return err
		}
		if s.Trailer == nil {
			s.Trailer = trailer
		}
		// Handle hybrid-reference PDFs with /XRefStm pointing to a companion xref stream.
		if xrefStmOff, ok := trailer.GetAs[Int]("XRefStm"); ok && int64(xrefStmOff) > 0 && !visited[int64(xrefStmOff)] {
			visited[int64(xrefStmOff)] = true
			if _, err := s.parseXRefAt(int64(xrefStmOff)); err != nil {
				return err
			}
		}
		prev, ok := trailer.GetAs[Int]("Prev")
		if !ok {
			break
		}
		cur = int64(prev)
	}
	return nil
}

func (s *Store) parseXRefAt(offset int64) (*Dict, error) {
	if offset < 0 || offset >= int64(len(s.Raw)) {
		return nil, fmt.Errorf("syntax: xref offset %d out of range", offset)
	}
	l := newLexer(s.Raw, int(offset))
	tok, err := l.peek()
	if err != nil {
		return nil, err
	}
	if tok.kind == tokKeyword && bytes.Equal(tok.raw, []byte("xref")) {
		return s.parseClassicXRef(l)
	}
	if tok.kind == tokInt {
		return s.parseXRefStream(offset)
	}
	return nil, fmt.Errorf("syntax: expected 'xref' or xref stream at offset %d", offset)
}

func (s *Store) parseClassicXRef(l *lexer) (*Dict, error) {
	_, _ = l.next() // consume "xref"
	for {
		tok, err := l.peek()
		if err != nil {
			return nil, err
		}
		if tok.kind == tokKeyword && bytes.Equal(tok.raw, []byte("trailer")) {
			_, _ = l.next()
			obj, err := l.parseObject()
			if err != nil {
				return nil, fmt.Errorf("syntax: parse trailer dict: %w", err)
			}
			dict, ok := obj.(*Dict)
			if !ok {
				return nil, errors.New("syntax: trailer is not a dictionary")
			}
			return dict, nil
		}
		startTok, err := l.next()
		if err != nil || startTok.kind != tokInt {
			return nil, fmt.Errorf("syntax: expected xref subsection start at %d", l.pos)
		}
		countTok, err := l.next()
		if err != nil || countTok.kind != tokInt {
			return nil, fmt.Errorf("syntax: expected xref subsection count at %d", l.pos)
		}
		startNum := int(startTok.intV)
		count := int(countTok.intV)
		for i := 0; i < count; i++ {
			offTok, err := l.next()
			if err != nil || offTok.kind != tokInt {
				return nil, fmt.Errorf("syntax: expected xref entry offset for obj %d", startNum+i)
			}
			genTok, err := l.next()
			if err != nil || genTok.kind != tokInt {
				return nil, fmt.Errorf("syntax: expected xref entry gen for obj %d", startNum+i)
			}
			flagTok, err := l.next()
			if err != nil || flagTok.kind != tokKeyword {
				return nil, fmt.Errorf("syntax: expected xref entry flag for obj %d", startNum+i)
			}
			num := startNum + i
			// Later revisions are loaded first; do not overwrite newer entries with older ones.
			if _, exists := s.XRef[num]; !exists {
				s.XRef[num] = XRefEntry{
					InUse:  bytes.Equal(flagTok.raw, []byte("n")),
					Offset: offTok.intV,
					Gen:    int(genTok.intV),
				}
			}
		}
	}
}

func (s *Store) parseXRefStream(offset int64) (*Dict, error) {
	obj, err := s.readIndirectObjectAt(offset, 0, 0)
	if err != nil {
		return nil, fmt.Errorf("syntax: parse xref stream at %d: %w", offset, err)
	}
	stm, ok := obj.(*Stream)
	if !ok {
		return nil, fmt.Errorf("syntax: object at %d is not a stream", offset)
	}
	if typ, ok := stm.Dict.GetAs[Name]("Type"); !ok || typ != "XRef" {
		return nil, fmt.Errorf("syntax: stream at %d has /Type %q, want XRef", offset, typ)
	}

	wArr, ok := stm.Dict.GetAs[*Array]("W")
	if !ok || wArr.Len() != 3 {
		return nil, errors.New("syntax: xref stream missing valid /W array")
	}
	var w [3]int
	for i := 0; i < 3; i++ {
		v, ok := wArr.AtAs[Int](i)
		if !ok || v < 0 || v > 8 {
			return nil, fmt.Errorf("syntax: invalid xref stream /W[%d]", i)
		}
		w[i] = int(v)
	}
	entrySize := w[0] + w[1] + w[2]
	if entrySize == 0 {
		return nil, errors.New("syntax: xref stream /W sums to 0")
	}

	sizeInt, ok := stm.Dict.GetAs[Int]("Size")
	if !ok || sizeInt < 0 {
		return nil, errors.New("syntax: xref stream missing /Size")
	}

	// Build subsection [start, count] pairs from /Index or default [0 Size].
	type subsec struct{ start, count int }
	var subs []subsec
	if idxArr, ok := stm.Dict.GetAs[*Array]("Index"); ok && idxArr.Len() >= 2 && idxArr.Len()%2 == 0 {
		for i := 0; i < idxArr.Len(); i += 2 {
			st, ok1 := idxArr.AtAs[Int](i)
			cnt, ok2 := idxArr.AtAs[Int](i + 1)
			if !ok1 || !ok2 {
				return nil, errors.New("syntax: invalid /Index entry in xref stream")
			}
			subs = append(subs, subsec{start: int(st), count: int(cnt)})
		}
	} else {
		subs = []subsec{{start: 0, count: int(sizeInt)}}
	}

	decoded, err := DecodeStream(stm, nil)
	if err != nil {
		return nil, fmt.Errorf("syntax: decode xref stream: %w", err)
	}

	pos := 0
	for _, sub := range subs {
		for i := 0; i < sub.count; i++ {
			if pos+entrySize > len(decoded) {
				return nil, errors.New("syntax: truncated xref stream data")
			}
			f1 := uint64(1) // per ISO 32000-2 §7.5.8.2, omitted type field defaults to 1
			if w[0] > 0 {
				f1 = readBigEndianUint(decoded[pos : pos+w[0]])
			}
			f2 := readBigEndianUint(decoded[pos+w[0] : pos+w[0]+w[1]])
			f3 := readBigEndianUint(decoded[pos+w[0]+w[1] : pos+entrySize])
			pos += entrySize

			num := sub.start + i
			if _, exists := s.XRef[num]; exists {
				continue
			}
			switch f1 {
			case 0:
				s.XRef[num] = XRefEntry{InUse: false, Offset: int64(f2), Gen: int(f3)}
			case 1:
				s.XRef[num] = XRefEntry{InUse: true, Compressed: false, Offset: int64(f2), Gen: int(f3)}
			case 2:
				s.XRef[num] = XRefEntry{InUse: true, Compressed: true, Offset: int64(f2), Gen: int(f3)}
			}
		}
	}
	return stm.Dict, nil
}

func readBigEndianUint(b []byte) uint64 {
	var v uint64
	for _, c := range b {
		v = (v << 8) | uint64(c)
	}
	return v
}

func parseHeaderVersion(raw []byte) (Version, error) {
	lineEnd := bytes.IndexAny(raw[:min(len(raw), 32)], "\r\n")
	if lineEnd < 0 {
		lineEnd = min(len(raw), 32)
	}
	line := strings.TrimPrefix(string(raw[:lineEnd]), "%PDF-")
	majStr, minStr, ok := strings.Cut(strings.TrimSpace(line), ".")
	if !ok {
		return Version{}, fmt.Errorf("syntax: invalid PDF header %q", raw[:lineEnd])
	}
	maj, err1 := strconv.Atoi(majStr)
	minV, err2 := strconv.Atoi(minStr)
	if err1 != nil || err2 != nil || maj < 1 || maj > 2 || minV < 0 || minV > 9 {
		return Version{}, fmt.Errorf("syntax: invalid PDF version %q", line)
	}
	return Version{Major: maj, Minor: minV}, nil
}

func findStartXRef(raw []byte) (int64, error) {
	tailStart := max(0, len(raw)-2048)
	tail := raw[tailStart:]
	idx := bytes.LastIndex(tail, []byte("startxref"))
	if idx < 0 {
		// Search entire file as fallback.
		idx = bytes.LastIndex(raw, []byte("startxref"))
		if idx < 0 {
			return 0, errors.New("syntax: missing startxref marker")
		}
		tailStart = 0
		tail = raw
	}
	l := newLexer(tail, idx+len("startxref"))
	tok, err := l.next()
	if err != nil || tok.kind != tokInt {
		return 0, errors.New("syntax: invalid startxref offset")
	}
	return tok.intV, nil
}
