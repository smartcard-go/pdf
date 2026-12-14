package syntax

import (
	"bytes"
	"compress/lzw"
	"testing"
)

func TestObjectsAndGenericMethods(t *testing.T) {
	d := NewDict()
	d.Set("Type", Name("Catalog"))
	d.Set("Count", Int(3))
	d.Set("Scale", Real(1.5))
	d.Set("Title", EncodeTextString("Hello 世界"))
	d.Set("Kids", NewArray(IndirectRef{Num: 2, Gen: 0}, IndirectRef{Num: 3, Gen: 0}))

	if typ, ok := d.GetAs[Name]("Type"); !ok || typ != "Catalog" {
		t.Fatalf("Dict.GetAs[Name] = %q, %v", typ, ok)
	}
	if cnt, ok := d.GetAs[Int]("Count"); !ok || cnt != 3 {
		t.Fatalf("Dict.GetAs[Int] = %d, %v", cnt, ok)
	}
	if _, ok := d.GetAs[Name]("Count"); ok {
		t.Fatal("Dict.GetAs[Name] on Int must return false")
	}
	if title, ok := d.GetAs[String]("Title"); !ok || title.Text() != "Hello 世界" {
		t.Fatalf("UTF-16BE text roundtrip = %q, %v", title.Text(), ok)
	}
	arr, ok := d.GetAs[*Array]("Kids")
	if !ok {
		t.Fatal("Dict.GetAs[*Array] failed")
	}
	if ref, ok := arr.AtAs[IndirectRef](1); !ok || ref.Num != 3 {
		t.Fatalf("Array.AtAs[IndirectRef](1) = %+v, %v", ref, ok)
	}

	// Round-trip encode + lex/parse.
	var buf bytes.Buffer
	d.Encode(&buf)
	parsed, err := newLexer(buf.Bytes(), 0).parseObject()
	if err != nil {
		t.Fatalf("parseObject: %v (raw=%s)", err, buf.String())
	}
	pd, ok := parsed.(*Dict)
	if !ok {
		t.Fatalf("parsed type = %T, want *Dict", parsed)
	}
	if title, ok := pd.GetAs[String]("Title"); !ok || title.Text() != "Hello 世界" {
		t.Fatalf("re-parsed UTF-16BE title = %q, %v", title.Text(), ok)
	}
}

func TestFlateAndPNGPredictorDecode(t *testing.T) {
	// Build 2 rows of 3 bytes each with PNG Up (filter=2) predictor.
	// Row 0: [1, 10, 20], Row 1 raw: [1, 15, 25] -> Up delta: [0, 5, 5].
	encodedRows := []byte{
		2, 1, 10, 20, // Up with prev=0 -> [1, 10, 20]
		2, 0, 5, 5, // Up with prev=[1,10,20] -> [1, 15, 25]
	}
	comp, err := EncodeFlate(encodedRows)
	if err != nil {
		t.Fatal(err)
	}
	parms := NewDict()
	parms.Set("Predictor", Int(12))
	parms.Set("Columns", Int(3))

	d := NewDict()
	d.Set("Filter", Name("FlateDecode"))
	d.Set("DecodeParms", parms)

	got, err := DecodeStream(NewStream(d, comp), nil)
	if err != nil {
		t.Fatalf("DecodeStream PNG Up: %v", err)
	}
	want := []byte{1, 10, 20, 1, 15, 25}
	if !bytes.Equal(got, want) {
		t.Fatalf("decoded = %v, want %v", got, want)
	}
}

func TestStoreFullAndIncrementalRoundTrip(t *testing.T) {
	st := NewStore()
	info := NewDict()
	info.Set("Title", EncodeTextString("Original"))
	infoRef := st.Alloc(info)

	pages := NewDict()
	pages.Set("Type", Name("Pages"))
	pages.Set("Kids", NewArray())
	pages.Set("Count", Int(0))
	pagesRef := st.Alloc(pages)

	root := NewDict()
	root.Set("Type", Name("Catalog"))
	root.Set("Pages", pagesRef)
	rootRef := st.Alloc(root)

	st.Trailer.Set("Root", rootRef)
	st.Trailer.Set("Info", infoRef)

	var base bytes.Buffer
	if err := st.WriteFull(&base, nil); err != nil {
		t.Fatalf("WriteFull: %v", err)
	}

	reopened, err := Parse(base.Bytes())
	if err != nil {
		t.Fatalf("Parse base: %v", err)
	}
	gotInfo, err := reopened.DictFieldAs[*Dict](reopened.Trailer, "Info")
	if err != nil {
		t.Fatalf("DictFieldAs Info: %v", err)
	}
	if s, ok := gotInfo.GetAs[String]("Title"); !ok || s.Text() != "Original" {
		t.Fatalf("got Title = %q", s.Text())
	}

	// Modify Info via byte-preserving incremental update.
	updatedInfo := gotInfo.Clone().(*Dict)
	updatedInfo.Set("Title", EncodeTextString("Updated Rev 2"))
	reopened.Set(infoRef.Num, updatedInfo)

	var inc bytes.Buffer
	if err := reopened.WriteIncremental(&inc, nil); err != nil {
		t.Fatalf("WriteIncremental: %v", err)
	}
	if !bytes.HasPrefix(inc.Bytes(), base.Bytes()) {
		t.Fatal("incremental update did not preserve base PDF prefix byte-for-byte")
	}

	final, err := Parse(inc.Bytes())
	if err != nil {
		t.Fatalf("Parse incremental: %v", err)
	}
	finalInfo, err := final.DictFieldAs[*Dict](final.Trailer, "Info")
	if err != nil {
		t.Fatalf("DictFieldAs final Info: %v", err)
	}
	if s, ok := finalInfo.GetAs[String]("Title"); !ok || s.Text() != "Updated Rev 2" {
		t.Fatalf("final Title = %q, want Updated Rev 2", s.Text())
	}
}

func TestLZWDecodeAndPredictors(t *testing.T) {
	// Payload large & varied enough to cross 9->10->11->12 bit widths and table resets.
	var payload bytes.Buffer
	for i := 0; i < 800; i++ {
		payload.WriteString("ISO 32000-2 LZWDecode test line ")
		payload.WriteByte(byte('0' + (i % 10)))
		payload.WriteByte(byte('A' + (i % 26)))
		payload.WriteByte(byte('a' + ((i * 7) % 26)))
		payload.WriteByte('\n')
	}
	want := payload.Bytes()

	for _, ec := range []struct {
		name        string
		earlyChange bool
		paramVal    int
	}{
		{"EarlyChange1_Default", true, -1},
		{"EarlyChange1_Explicit", true, 1},
		{"EarlyChange0", false, 0},
	} {
		t.Run(ec.name, func(t *testing.T) {
			encoded := EncodeLZW(want, ec.earlyChange)
			d := NewDict()
			d.Set("Filter", Name("LZWDecode"))
			if ec.paramVal >= 0 {
				dp := NewDict()
				dp.Set("EarlyChange", Int(ec.paramVal))
				d.Set("DecodeParms", dp)
			}
			got, err := DecodeStream(NewStream(d, encoded), nil)
			if err != nil {
				t.Fatalf("DecodeStream(LZWDecode): %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("LZWDecode mismatch: got %d bytes, want %d bytes", len(got), len(want))
			}
		})
	}

	// Cross-validate our LZWDecode against Go stdlib compress/lzw (TIFF MSB, EarlyChange=0).
	t.Run("StdlibCompressLZW_MSB_EarlyChange0", func(t *testing.T) {
		var buf bytes.Buffer
		w := lzw.NewWriter(&buf, lzw.MSB, 8)
		if _, err := w.Write(want); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		d := NewDict()
		d.Set("Filter", Name("LZWDecode"))
		dp := NewDict()
		dp.Set("EarlyChange", Int(0))
		d.Set("DecodeParms", dp)
		got, err := DecodeStream(NewStream(d, buf.Bytes()), nil)
		if err != nil {
			t.Fatalf("DecodeStream(stdlib LZW): %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("stdlib LZWDecode mismatch: got %d bytes, want %d bytes", len(got), len(want))
		}
	})
}

func TestWriteCompressedObjStmXRef(t *testing.T) {
	st := NewStore()
	pages := NewDict()
	pages.Set("Type", Name("Pages"))
	pages.Set("Kids", NewArray())
	pages.Set("Count", Int(0))
	pagesRef := st.Alloc(pages)

	info := NewDict()
	info.Set("Title", EncodeTextString("Compressed XRef/ObjStm Test"))
	infoRef := st.Alloc(info)

	root := NewDict()
	root.Set("Type", Name("Catalog"))
	root.Set("Pages", pagesRef)
	rootRef := st.Alloc(root)

	st.Trailer.Set("Root", rootRef)
	st.Trailer.Set("Info", infoRef)

	var buf bytes.Buffer
	if err := st.WriteCompressed(&buf, nil); err != nil {
		t.Fatalf("WriteCompressed: %v", err)
	}
	raw := buf.Bytes()
	if !bytes.Contains(raw, []byte("/Type /ObjStm")) || !bytes.Contains(raw, []byte("/Type /XRef")) {
		t.Fatalf("expected /ObjStm and /XRef streams in compressed output")
	}

	parsed, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse compressed PDF: %v", err)
	}
	gotInfo, err := parsed.DictFieldAs[*Dict](parsed.Trailer, "Info")
	if err != nil {
		t.Fatalf("resolve Info from compressed ObjStm: %v", err)
	}
	title, ok := gotInfo.GetAs[String]("Title")
	if !ok || title.Text() != "Compressed XRef/ObjStm Test" {
		t.Fatalf("Title = %q, want Compressed XRef/ObjStm Test", title.Text())
	}
}

