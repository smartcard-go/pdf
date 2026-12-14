package syntax

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"slices"
)

// Encryptor is implemented by crypto security handlers to encrypt strings and
// streams during full or incremental PDF serialization.
type Encryptor interface {
	EncryptString(objNum, gen int, data []byte) ([]byte, error)
	EncryptStream(objNum, gen int, dict *Dict, data []byte) ([]byte, error)
	EncryptDict() *Dict
}

// WriteFull writes a complete, canonical PDF file containing all live objects
// in s to w. If enc is non-nil, its /Encrypt dictionary is allocated and every
// string/stream (other than /Encrypt and trailer /ID) is encrypted.
func (s *Store) WriteFull(w io.Writer, enc Encryptor) error {
	var buf bytes.Buffer

	// Header + binary comment (ISO 32000-2 §7.5.2).
	ver := s.Version
	if ver.Major == 0 {
		ver = Version{Major: 1, Minor: 7}
	}
	fmt.Fprintf(&buf, "%%PDF-%d.%d\n%%\xe2\xe3\xcf\xd3\n", ver.Major, ver.Minor)

	// Collect all live indirect object numbers (excluding old /Encrypt and old /XRef/ObjStm).
	objMap := make(map[int]Object)
	for num, entry := range s.XRef {
		if !entry.InUse || s.Deleted[num] {
			continue
		}
		if s.EncryptRef != nil && num == s.EncryptRef.Num {
			continue
		}
		if _, mod := s.Modified[num]; mod {
			continue
		}
		obj, err := s.GetObject(IndirectRef{Num: num, Gen: 0})
		if err != nil {
			return fmt.Errorf("syntax: load object %d for write: %w", num, err)
		}
		// Skip old XRef and ObjStm streams on full rewrite since we flatten to fresh classic xref.
		if stm, ok := obj.(*Stream); ok {
			if typ, ok := stm.Dict.GetAs[Name]("Type"); ok && (typ == "XRef" || typ == "ObjStm") {
				continue
			}
		}
		objMap[num] = obj
	}
	for num, obj := range s.Modified {
		if s.Deleted[num] {
			continue
		}
		objMap[num] = obj
	}

	trailer := s.Trailer.Clone().(*Dict)
	// Strip XRef-stream-only keys and stale incremental keys on full rewrite.
	for _, k := range []Name{"Prev", "XRefStm", "W", "Index", "Filter", "DecodeParms", "Length", "Type", "Encrypt"} {
		trailer.Delete(k)
	}

	// Ensure trailer /ID exists (mandatory for encrypted PDFs per ISO 32000-2 §7.6).
	if !trailer.Has("ID") {
		var id [16]byte
		_, _ = rand.Read(id[:])
		sID := NewHexString(id[:])
		trailer.Set("ID", NewArray(sID, sID))
	}

	// Allocate /Encrypt dict if encrypting.
	var encNum int
	if enc != nil {
		encNum = s.NextObjNum
		for _, exists := objMap[encNum]; exists; _, exists = objMap[encNum] {
			encNum++
		}
		objMap[encNum] = enc.EncryptDict().Clone()
		trailer.Set("Encrypt", IndirectRef{Num: encNum, Gen: 0})
	}

	nums := make([]int, 0, len(objMap))
	maxNum := 0
	for num := range objMap {
		if num <= 0 {
			continue
		}
		nums = append(nums, num)
		if num > maxNum {
			maxNum = num
		}
	}
	slices.Sort(nums)

	offsets := make(map[int]int64, len(nums))
	for _, num := range nums {
		offsets[num] = int64(buf.Len())
		obj := objMap[num]
		if enc != nil && num != encNum {
			var err error
			obj, err = encryptObject(enc, num, 0, obj)
			if err != nil {
				return fmt.Errorf("syntax: encrypt object %d: %w", num, err)
			}
		}
		fmt.Fprintf(&buf, "%d 0 obj\n", num)
		obj.Encode(&buf)
		buf.WriteString("\nendobj\n")
	}

	xrefOffset := int64(buf.Len())
	size := maxNum + 1
	fmt.Fprintf(&buf, "xref\n0 %d\n", size)
	buf.WriteString("0000000000 65535 f \n")
	for num := 1; num < size; num++ {
		if off, ok := offsets[num]; ok {
			fmt.Fprintf(&buf, "%010d 00000 n \n", off)
		} else {
			buf.WriteString("0000000000 65535 f \n")
		}
	}

	trailer.Set("Size", Int(size))
	buf.WriteString("trailer\n")
	trailer.Encode(&buf)
	fmt.Fprintf(&buf, "\nstartxref\n%d\n%%%%EOF\n", xrefOffset)

	_, err := w.Write(buf.Bytes())
	return err
}

// WriteIncremental appends ONLY modified/newly allocated objects in s as a
// byte-preserving incremental update revision on top of s.Raw (ISO 32000-2 §7.5.6).
// If s.Raw is empty, it falls back to WriteFull.
func (s *Store) WriteIncremental(w io.Writer, enc Encryptor) error {
	if len(s.Raw) == 0 {
		return s.WriteFull(w, enc)
	}

	var buf bytes.Buffer
	buf.Write(s.Raw)
	if buf.Len() > 0 && buf.Bytes()[buf.Len()-1] != '\n' {
		buf.WriteByte('\n')
	}

	nums := make([]int, 0, len(s.Modified))
	maxNum := 0
	if sz, ok := s.Trailer.GetAs[Int]("Size"); ok && int(sz)-1 > maxNum {
		maxNum = int(sz) - 1
	}
	for num := range s.Modified {
		if num <= 0 || s.Deleted[num] {
			continue
		}
		nums = append(nums, num)
		if num > maxNum {
			maxNum = num
		}
	}
	slices.Sort(nums)

	offsets := make(map[int]int64, len(nums))
	for _, num := range nums {
		offsets[num] = int64(buf.Len())
		obj := s.Modified[num]
		if enc != nil {
			var err error
			obj, err = encryptObject(enc, num, 0, obj)
			if err != nil {
				return fmt.Errorf("syntax: encrypt incremental object %d: %w", num, err)
			}
		}
		fmt.Fprintf(&buf, "%d 0 obj\n", num)
		obj.Encode(&buf)
		buf.WriteString("\nendobj\n")
	}

	xrefOffset := int64(buf.Len())
	buf.WriteString("xref\n")
	// Write compact contiguous subsections for modified objects.
	for i := 0; i < len(nums); {
		j := i + 1
		for j < len(nums) && nums[j] == nums[j-1]+1 {
			j++
		}
		fmt.Fprintf(&buf, "%d %d\n", nums[i], j-i)
		for k := i; k < j; k++ {
			fmt.Fprintf(&buf, "%010d 00000 n \n", offsets[nums[k]])
		}
		i = j
	}

	trailer := s.Trailer.Clone().(*Dict)
	for _, k := range []Name{"XRefStm", "W", "Index", "Filter", "DecodeParms", "Length", "Type"} {
		trailer.Delete(k)
	}
	trailer.Set("Size", Int(maxNum+1))
	trailer.Set("Prev", Int(s.StartXRef))

	buf.WriteString("trailer\n")
	trailer.Encode(&buf)
	fmt.Fprintf(&buf, "\nstartxref\n%d\n%%%%EOF\n", xrefOffset)

	_, err := w.Write(buf.Bytes())
	return err
}

// WriteCompressed writes a complete PDF 1.5+ / 2.0 file using compressed Object
// Streams (/Type /ObjStm, ISO 32000-2 §7.5.7) and a Flate-compressed
// Cross-Reference Stream (/Type /XRef with PNG Up predictor, §7.5.8).
func (s *Store) WriteCompressed(w io.Writer, enc Encryptor) error {
	var buf bytes.Buffer

	ver := s.Version
	if ver.Major == 0 || (ver.Major == 1 && ver.Minor < 5) {
		ver = Version{Major: 1, Minor: 7}
	}
	fmt.Fprintf(&buf, "%%PDF-%d.%d\n%%\xe2\xe3\xcf\xd3\n", ver.Major, ver.Minor)

	// Collect all live indirect objects, flattening any prior XRef/ObjStm streams.
	objMap := make(map[int]Object)
	for num, entry := range s.XRef {
		if !entry.InUse || s.Deleted[num] {
			continue
		}
		if s.EncryptRef != nil && num == s.EncryptRef.Num {
			continue
		}
		if _, mod := s.Modified[num]; mod {
			continue
		}
		obj, err := s.GetObject(IndirectRef{Num: num, Gen: 0})
		if err != nil {
			return fmt.Errorf("syntax: load object %d for compressed write: %w", num, err)
		}
		if stm, ok := obj.(*Stream); ok {
			if typ, ok := stm.Dict.GetAs[Name]("Type"); ok && (typ == "XRef" || typ == "ObjStm") {
				continue
			}
		}
		objMap[num] = obj
	}
	for num, obj := range s.Modified {
		if s.Deleted[num] {
			continue
		}
		objMap[num] = obj
	}

	trailer := s.Trailer.Clone().(*Dict)
	for _, k := range []Name{"Prev", "XRefStm", "W", "Index", "Filter", "DecodeParms", "Length", "Type", "Encrypt"} {
		trailer.Delete(k)
	}
	if !trailer.Has("ID") {
		var id [16]byte
		_, _ = rand.Read(id[:])
		sID := NewHexString(id[:])
		trailer.Set("ID", NewArray(sID, sID))
	}

	nextFree := s.NextObjNum
	for num := range objMap {
		if num >= nextFree {
			nextFree = num + 1
		}
	}
	allocNum := func() int {
		for {
			if _, exists := objMap[nextFree]; !exists {
				n := nextFree
				nextFree++
				return n
			}
			nextFree++
		}
	}

	var encNum int
	if enc != nil {
		encNum = allocNum()
		objMap[encNum] = enc.EncryptDict().Clone()
		trailer.Set("Encrypt", IndirectRef{Num: encNum, Gen: 0})
	}

	// Partition objects into uncompressed (streams, /Encrypt, /Type /Sig,
	// /Type /DocTimeStamp) and compressible non-stream objects.
	var directNums, compressedNums []int
	for num, obj := range objMap {
		if num <= 0 {
			continue
		}
		if isUncompressibleObject(num, encNum, obj) {
			directNums = append(directNums, num)
		} else {
			compressedNums = append(compressedNums, num)
		}
	}
	slices.Sort(directNums)
	slices.Sort(compressedNums)

	type xrefRec struct {
		typ    byte
		field2 uint64
		field3 uint64
	}
	records := make(map[int]xrefRec)

	// Write uncompressed objects directly.
	for _, num := range directNums {
		records[num] = xrefRec{typ: 1, field2: uint64(buf.Len()), field3: 0}
		obj := objMap[num]
		if enc != nil && num != encNum {
			var err error
			obj, err = encryptObject(enc, num, 0, obj)
			if err != nil {
				return fmt.Errorf("syntax: encrypt object %d: %w", num, err)
			}
		}
		fmt.Fprintf(&buf, "%d 0 obj\n", num)
		obj.Encode(&buf)
		buf.WriteString("\nendobj\n")
	}

	// Pack compressible objects into /Type /ObjStm chunks (max 100 objects per stream).
	const chunkSize = 100
	for start := 0; start < len(compressedNums); start += chunkSize {
		end := start + chunkSize
		if end > len(compressedNums) {
			end = len(compressedNums)
		}
		chunk := compressedNums[start:end]
		stmNum := allocNum()

		var hdrBuf, bodyBuf bytes.Buffer
		for idx, num := range chunk {
			off := bodyBuf.Len()
			if idx > 0 {
				hdrBuf.WriteByte(' ')
			}
			fmt.Fprintf(&hdrBuf, "%d %d", num, off)
			objMap[num].Encode(&bodyBuf)
			bodyBuf.WriteByte('\n')
			records[num] = xrefRec{typ: 2, field2: uint64(stmNum), field3: uint64(idx)}
		}
		hdrBuf.WriteByte('\n')
		first := hdrBuf.Len()
		rawStm := append(hdrBuf.Bytes(), bodyBuf.Bytes()...)
		flated, err := EncodeFlate(rawStm)
		if err != nil {
			return fmt.Errorf("syntax: compress ObjStm %d: %w", stmNum, err)
		}
		stmDict := NewDict()
		stmDict.Set("Type", Name("ObjStm"))
		stmDict.Set("N", Int(len(chunk)))
		stmDict.Set("First", Int(first))
		stmDict.Set("Filter", Name("FlateDecode"))
		var objStm Object = NewStream(stmDict, flated)
		if enc != nil {
			// Objects inside ObjStm are not individually encrypted; the ObjStm
			// stream itself is encrypted once as a single stream (ISO 32000-2 §7.6.1).
			objStm, err = encryptObject(enc, stmNum, 0, objStm)
			if err != nil {
				return fmt.Errorf("syntax: encrypt ObjStm %d: %w", stmNum, err)
			}
		}
		records[stmNum] = xrefRec{typ: 1, field2: uint64(buf.Len()), field3: 0}
		fmt.Fprintf(&buf, "%d 0 obj\n", stmNum)
		objStm.Encode(&buf)
		buf.WriteString("\nendobj\n")
	}

	// Allocate and encode the /Type /XRef stream itself.
	xrefNum := allocNum()
	xrefOffset := uint64(buf.Len())
	records[xrefNum] = xrefRec{typ: 1, field2: xrefOffset, field3: 0}
	size := xrefNum + 1
	for num := range records {
		if num+1 > size {
			size = num + 1
		}
	}

	// Choose field2 width: 4 bytes if offsets/objNums fit in uint32, else 8 bytes.
	f2Width := 4
	if xrefOffset > 0xFFFFFFFF {
		f2Width = 8
	}
	rowWidth := 1 + f2Width + 2
	rawRows := make([]byte, 0, size*rowWidth)
	row := make([]byte, rowWidth)
	for num := 0; num < size; num++ {
		var rec xrefRec
		if num == 0 {
			rec = xrefRec{typ: 0, field2: 0, field3: 65535}
		} else if r, ok := records[num]; ok {
			rec = r
		} else {
			rec = xrefRec{typ: 0, field2: 0, field3: 0}
		}
		row[0] = rec.typ
		for i := 0; i < f2Width; i++ {
			shift := uint((f2Width - 1 - i) * 8)
			row[1+i] = byte(rec.field2 >> shift)
		}
		row[1+f2Width] = byte(rec.field3 >> 8)
		row[2+f2Width] = byte(rec.field3)
		rawRows = append(rawRows, row...)
	}

	// Apply PNG Up predictor (Predictor 12) for compact XRef streams.
	predicted := encodePNGUp(rawRows, rowWidth)
	flatedXRef, err := EncodeFlate(predicted)
	if err != nil {
		return fmt.Errorf("syntax: compress XRef stream: %w", err)
	}

	xrefDict := trailer.Clone().(*Dict)
	xrefDict.Set("Type", Name("XRef"))
	xrefDict.Set("Size", Int(size))
	xrefDict.Set("W", NewArray(Int(1), Int(f2Width), Int(2)))
	xrefDict.Set("Filter", Name("FlateDecode"))
	dp := NewDict()
	dp.Set("Predictor", Int(12))
	dp.Set("Columns", Int(rowWidth))
	xrefDict.Set("DecodeParms", dp)

	xrefStm := NewStream(xrefDict, flatedXRef)
	fmt.Fprintf(&buf, "%d 0 obj\n", xrefNum)
	xrefStm.Encode(&buf)
	buf.WriteString("\nendobj\n")
	fmt.Fprintf(&buf, "startxref\n%d\n%%%%EOF\n", xrefOffset)

	_, err = w.Write(buf.Bytes())
	return err
}

func isUncompressibleObject(num, encNum int, obj Object) bool {
	if num == encNum {
		return true
	}
	if _, isStream := obj.(*Stream); isStream {
		return true
	}
	if d, ok := obj.(*Dict); ok {
		if typ, ok := d.GetAs[Name]("Type"); ok && (typ == "Sig" || typ == "DocTimeStamp") {
			return true
		}
	}
	return false
}

func encodePNGUp(raw []byte, rowWidth int) []byte {
	rows := len(raw) / rowWidth
	out := make([]byte, 0, rows*(rowWidth+1))
	prev := make([]byte, rowWidth)
	for r := 0; r < rows; r++ {
		cur := raw[r*rowWidth : (r+1)*rowWidth]
		out = append(out, 2) // PNG Up filter byte
		for i := 0; i < rowWidth; i++ {
			out = append(out, cur[i]-prev[i])
		}
		copy(prev, cur)
	}
	return out
}

func encryptObject(enc Encryptor, num, gen int, obj Object) (Object, error) {
	switch v := obj.(type) {
	case String:
		ct, err := enc.EncryptString(num, gen, v.Bytes)
		if err != nil {
			return nil, err
		}
		return String{Bytes: ct, Hex: true}, nil
	case *Array:
		out := make([]Object, len(v.Items))
		for i, item := range v.Items {
			e, err := encryptObject(enc, num, gen, item)
			if err != nil {
				return nil, err
			}
			out[i] = e
		}
		return &Array{Items: out}, nil
	case *Dict:
		// Never encrypt /Contents inside a /Type /Sig or /DocTimeStamp dictionary (ISO 32000-2 §7.6.1).
		isSig := false
		if typ, ok := v.GetAs[Name]("Type"); ok && (typ == "Sig" || typ == "DocTimeStamp") {
			isSig = true
		}
		out := NewDict()
		for _, k := range v.Keys() {
			val, _ := v.Get(k)
			if isSig && k == "Contents" {
				out.Set(k, val.Clone())
				continue
			}
			e, err := encryptObject(enc, num, gen, val)
			if err != nil {
				return nil, err
			}
			out.Set(k, e)
		}
		return out, nil
	case *Stream:
		eDictObj, err := encryptObject(enc, num, gen, v.Dict)
		if err != nil {
			return nil, err
		}
		eDict := eDictObj.(*Dict)
		ct, err := enc.EncryptStream(num, gen, eDict, v.Data)
		if err != nil {
			return nil, err
		}
		return NewStream(eDict, ct), nil
	default:
		return obj, nil
	}
}
