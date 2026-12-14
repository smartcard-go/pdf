package syntax

import (
	"bytes"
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
