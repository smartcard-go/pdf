package pdf

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/smartcard-go/pdf/syntax"
)

// FormField describes an AcroForm interactive form field (ISO 32000-2 §12.7).
type FormField struct {
	// Name is the fully qualified field name (e.g. "customer.name").
	Name string
	// Type is the PDF /FT field type: "Tx" (text), "Btn" (button/checkbox),
	// "Ch" (choice), or "Sig" (signature).
	Type string
	// Value is the string value (/V) for text/choice fields, or the state name
	// ("Yes"/"Off") for checkboxes.
	Value string
	// Checked is true for checkbox/button fields whose state is not "Off".
	Checked bool
	// Rect is the widget annotation rectangle [llx lly urx ury].
	Rect [4]float64
	// PageIndex is the 0-based page index containing the widget (-1 if unknown).
	PageIndex int
}

// FormFields returns all AcroForm fields in d.
func (d *Document) FormFields() ([]FormField, error) {
	root, err := d.store.GetObjectAs[*syntax.Dict](d.rootRef)
	if err != nil {
		return nil, err
	}
	if !root.Has("AcroForm") {
		return nil, nil
	}
	af, err := d.store.DictFieldAs[*syntax.Dict](root, "AcroForm")
	if err != nil || !af.Has("Fields") {
		return nil, nil
	}
	fields, err := d.store.DictFieldAs[*syntax.Array](af, "Fields")
	if err != nil {
		return nil, nil
	}
	var out []FormField
	d.walkFormFields(fields, "", "", &out)
	return out, nil
}

func (d *Document) walkFormFields(fields *syntax.Array, prefix, inheritedFT string, out *[]FormField) {
	for i := 0; i < fields.Len(); i++ {
		fd, err := d.store.ResolveAs[*syntax.Dict](fields.Items[i])
		if err != nil {
			continue
		}
		name := prefix
		if t, ok := fd.GetAs[syntax.String]("T"); ok {
			part := t.Text()
			if name != "" {
				name += "." + part
			} else {
				name = part
			}
		}
		ft := inheritedFT
		if n, ok := fd.GetAs[syntax.Name]("FT"); ok {
			ft = string(n)
		}
		if kids, err := d.store.DictFieldAs[*syntax.Array](fd, "Kids"); err == nil && kids.Len() > 0 {
			// Distinguish child fields vs pure widget annotations for the same field.
			hasNamedKids := false
			for j := 0; j < kids.Len(); j++ {
				if kd, err := d.store.ResolveAs[*syntax.Dict](kids.Items[j]); err == nil && kd.Has("T") {
					hasNamedKids = true
					break
				}
			}
			if hasNamedKids {
				d.walkFormFields(kids, name, ft, out)
				continue
			}
		}
		if name == "" && ft == "" {
			continue
		}
		ff := FormField{
			Name:      name,
			Type:      ft,
			PageIndex: d.findWidgetPageIndex(fd),
		}
		if r, ok := readRect(d.store, fd); ok {
			ff.Rect = r
		}
		if v, ok := fd.Get("V"); ok {
			if rv, err := d.store.Resolve(v); err == nil {
				switch val := rv.(type) {
				case syntax.String:
					ff.Value = val.Text()
				case syntax.Name:
					ff.Value = string(val)
				}
			}
		}
		if ft == "Btn" {
			state := ff.Value
			if state == "" {
				if as, ok := fd.GetAs[syntax.Name]("AS"); ok {
					state = string(as)
				}
			}
			if state == "" {
				state = "Off"
			}
			ff.Value = state
			ff.Checked = !strings.EqualFold(state, "Off")
		}
		*out = append(*out, ff)
	}
}

// AddTextField adds an interactive AcroForm text field (/FT /Tx) to pageIndex.
func (d *Document) AddTextField(pageIndex int, name string, rect [4]float64, defaultValue string) error {
	if name == "" {
		return errors.New("pdf: form field name is required")
	}
	if pageIndex < 0 || pageIndex >= len(d.pageRefs) {
		return fmt.Errorf("pdf: page index %d out of range", pageIndex)
	}
	pageRef := d.pageRefs[pageIndex]

	widget := syntax.NewDict()
	widget.Set("Type", syntax.Name("Annot"))
	widget.Set("Subtype", syntax.Name("Widget"))
	widget.Set("FT", syntax.Name("Tx"))
	widget.Set("T", syntax.EncodeTextString(name))
	widget.Set("V", syntax.EncodeTextString(defaultValue))
	widget.Set("DA", syntax.NewLiteralString([]byte("/Helv 11 Tf 0 g")))
	widget.Set("F", syntax.Int(4)) // Print
	widget.Set("P", pageRef)
	widget.Set("Rect", syntax.NewArray(
		syntax.Real(rect[0]), syntax.Real(rect[1]),
		syntax.Real(rect[2]), syntax.Real(rect[3]),
	))

	apRef, err := d.buildTextFieldAppearance(rect, defaultValue)
	if err != nil {
		return err
	}
	ap := syntax.NewDict()
	ap.Set("N", apRef)
	widget.Set("AP", ap)

	return d.attachFormWidget(pageRef, d.store.Alloc(widget))
}

// AddCheckbox adds an interactive AcroForm checkbox (/FT /Btn) to pageIndex.
func (d *Document) AddCheckbox(pageIndex int, name string, rect [4]float64, checked bool) error {
	if name == "" {
		return errors.New("pdf: form field name is required")
	}
	if pageIndex < 0 || pageIndex >= len(d.pageRefs) {
		return fmt.Errorf("pdf: page index %d out of range", pageIndex)
	}
	pageRef := d.pageRefs[pageIndex]

	state := syntax.Name("Off")
	if checked {
		state = syntax.Name("Yes")
	}

	widget := syntax.NewDict()
	widget.Set("Type", syntax.Name("Annot"))
	widget.Set("Subtype", syntax.Name("Widget"))
	widget.Set("FT", syntax.Name("Btn"))
	widget.Set("T", syntax.EncodeTextString(name))
	widget.Set("V", state)
	widget.Set("AS", state)
	widget.Set("F", syntax.Int(4))
	widget.Set("P", pageRef)
	widget.Set("Rect", syntax.NewArray(
		syntax.Real(rect[0]), syntax.Real(rect[1]),
		syntax.Real(rect[2]), syntax.Real(rect[3]),
	))

	onRef, offRef, err := d.buildCheckboxAppearances(rect)
	if err != nil {
		return err
	}
	nDict := syntax.NewDict()
	nDict.Set("Yes", onRef)
	nDict.Set("Off", offRef)
	ap := syntax.NewDict()
	ap.Set("N", nDict)
	widget.Set("AP", ap)

	return d.attachFormWidget(pageRef, d.store.Alloc(widget))
}

// FillForm updates AcroForm text (/FT /Tx) and checkbox (/FT /Btn) field values
// matching keys in values and regenerates their visual appearance streams (/AP /N).
// For checkboxes, values "true", "yes", "on", "1" check the box; "false", "no",
// "off", "0", "" uncheck it.
func (d *Document) FillForm(values map[string]string) error {
	if len(values) == 0 {
		return nil
	}
	root, err := d.store.GetObjectAs[*syntax.Dict](d.rootRef)
	if err != nil {
		return err
	}
	if !root.Has("AcroForm") {
		return errors.New("pdf: document has no /AcroForm")
	}
	af, err := d.store.DictFieldAs[*syntax.Dict](root, "AcroForm")
	if err != nil {
		return err
	}
	fields, err := d.store.DictFieldAs[*syntax.Array](af, "Fields")
	if err != nil {
		return err
	}

	updated := 0
	if err := d.fillFormFields(fields, "", "", values, &updated); err != nil {
		return err
	}
	if updated == 0 {
		return errors.New("pdf: no matching form fields found")
	}
	return nil
}

func (d *Document) fillFormFields(fields *syntax.Array, prefix, inheritedFT string, values map[string]string, updated *int) error {
	for i := 0; i < fields.Len(); i++ {
		ref, isRef := fields.Items[i].(syntax.IndirectRef)
		fd, err := d.store.ResolveAs[*syntax.Dict](fields.Items[i])
		if err != nil {
			continue
		}
		name := prefix
		if t, ok := fd.GetAs[syntax.String]("T"); ok {
			part := t.Text()
			if name != "" {
				name += "." + part
			} else {
				name = part
			}
		}
		ft := inheritedFT
		if n, ok := fd.GetAs[syntax.Name]("FT"); ok {
			ft = string(n)
		}
		if kids, err := d.store.DictFieldAs[*syntax.Array](fd, "Kids"); err == nil && kids.Len() > 0 {
			hasNamedKids := false
			for j := 0; j < kids.Len(); j++ {
				if kd, err := d.store.ResolveAs[*syntax.Dict](kids.Items[j]); err == nil && kd.Has("T") {
					hasNamedKids = true
					break
				}
			}
			if hasNamedKids {
				if err := d.fillFormFields(kids, name, ft, values, updated); err != nil {
					return err
				}
				continue
			}
		}

		newVal, match := values[name]
		if !match || ft == "Sig" {
			continue
		}

		cp := fd.Clone().(*syntax.Dict)
		rect, _ := readRect(d.store, cp)
		switch ft {
		case "Btn":
			checked := parseCheckboxBool(newVal)
			state := syntax.Name("Off")
			if checked {
				state = syntax.Name("Yes")
			}
			cp.Set("V", state)
			cp.Set("AS", state)
			if rect[2] != rect[0] && rect[3] != rect[1] {
				onRef, offRef, err := d.buildCheckboxAppearances(rect)
				if err != nil {
					return err
				}
				nDict := syntax.NewDict()
				nDict.Set("Yes", onRef)
				nDict.Set("Off", offRef)
				ap := syntax.NewDict()
				ap.Set("N", nDict)
				cp.Set("AP", ap)
			}
		default: // "Tx", "Ch"
			cp.Set("V", syntax.EncodeTextString(newVal))
			if rect[2] != rect[0] && rect[3] != rect[1] {
				apRef, err := d.buildTextFieldAppearance(rect, newVal)
				if err != nil {
					return err
				}
				ap := syntax.NewDict()
				ap.Set("N", apRef)
				cp.Set("AP", ap)
			}
		}
		if isRef {
			d.store.Set(ref.Num, cp)
		} else {
			fields.Items[i] = cp
		}
		*updated++
	}
	return nil
}

// FlattenForm bakes all non-signature AcroForm widget appearances directly into
// their target pages' content streams and removes the interactive widgets,
// preserving any /FT /Sig digital signature fields.
func (d *Document) FlattenForm() error {
	root, err := d.store.GetObjectAs[*syntax.Dict](d.rootRef)
	if err != nil {
		return err
	}
	if !root.Has("AcroForm") {
		return nil
	}
	af, err := d.store.DictFieldAs[*syntax.Dict](root, "AcroForm")
	if err != nil || !af.Has("Fields") {
		return nil
	}
	fields, err := d.store.DictFieldAs[*syntax.Array](af, "Fields")
	if err != nil {
		return nil
	}

	removedWidgetNums := make(map[int]bool)
	keptFields := syntax.NewArray()

	for i := 0; i < fields.Len(); i++ {
		item := fields.Items[i]
		fd, err := d.store.ResolveAs[*syntax.Dict](item)
		if err != nil {
			continue
		}
		ft, _ := fd.GetAs[syntax.Name]("FT")
		if ft == "Sig" {
			keptFields.Append(item)
			continue
		}
		if ref, ok := item.(syntax.IndirectRef); ok {
			removedWidgetNums[ref.Num] = true
		}

		pageIdx := d.findWidgetPageIndex(fd)
		if pageIdx < 0 {
			pageIdx = 0
		}
		if pageIdx >= len(d.pageRefs) {
			continue
		}
		rect, hasRect := readRect(d.store, fd)
		if !hasRect {
			continue
		}

		// Resolve normal appearance Form XObject stream (handles direct stream or state subdict).
		apRef := d.resolveWidgetNormalAppearance(fd)
		if apRef.Num == 0 {
			continue
		}
		page, err := d.Page(pageIdx)
		if err != nil {
			continue
		}
		xName, err := page.registerResource("XObject", "Fm", apRef)
		if err != nil {
			return err
		}
		var ops bytes.Buffer
		fmt.Fprintf(&ops, "q\n1 0 0 1 %.2f %.2f cm\n/%s Do\nQ\n", rect[0], rect[1], xName)
		if err := page.AppendContent(ops.Bytes()); err != nil {
			return err
		}
	}

	// Remove flattened widget annotations from every page's /Annots array.
	for _, pRef := range d.pageRefs {
		pd, err := d.store.GetObjectAs[*syntax.Dict](pRef)
		if err != nil || !pd.Has("Annots") {
			continue
		}
		annots, err := d.store.DictFieldAs[*syntax.Array](pd, "Annots")
		if err != nil {
			continue
		}
		filtered := syntax.NewArray()
		changed := false
		for _, a := range annots.Items {
			if ref, ok := a.(syntax.IndirectRef); ok && removedWidgetNums[ref.Num] {
				changed = true
				continue
			}
			filtered.Append(a)
		}
		if changed {
			pc := pd.Clone().(*syntax.Dict)
			if filtered.Len() == 0 {
				pc.Delete("Annots")
			} else {
				pc.Set("Annots", filtered)
			}
			d.store.Set(pRef.Num, pc)
		}
	}

	rootCopy := root.Clone().(*syntax.Dict)
	if keptFields.Len() == 0 {
		rootCopy.Delete("AcroForm")
	} else {
		afCopy := af.Clone().(*syntax.Dict)
		afCopy.Set("Fields", keptFields)
		afRef := d.store.Alloc(afCopy)
		rootCopy.Set("AcroForm", afRef)
	}
	d.store.Set(d.rootRef.Num, rootCopy)
	return nil
}

func (d *Document) attachFormWidget(pageRef, widgetRef syntax.IndirectRef) error {
	// Attach widget to page /Annots.
	pd, err := d.store.GetObjectAs[*syntax.Dict](pageRef)
	if err != nil {
		return err
	}
	pc := pd.Clone().(*syntax.Dict)
	var annots *syntax.Array
	if raw, ok := pc.Get("Annots"); ok {
		if existing, err := d.store.ResolveAs[*syntax.Array](raw); err == nil {
			annots = existing.Clone().(*syntax.Array)
		}
	}
	if annots == nil {
		annots = syntax.NewArray()
	}
	annots.Append(widgetRef)
	pc.Set("Annots", annots)
	d.store.Set(pageRef.Num, pc)

	// Attach widget to Catalog /AcroForm /Fields.
	root, err := d.store.GetObjectAs[*syntax.Dict](d.rootRef)
	if err != nil {
		return err
	}
	rootCopy := root.Clone().(*syntax.Dict)
	var af *syntax.Dict
	var afRef *syntax.IndirectRef
	if rawAF, ok := rootCopy.Get("AcroForm"); ok {
		if ref, isRef := rawAF.(syntax.IndirectRef); isRef {
			if existing, err := d.store.GetObjectAs[*syntax.Dict](ref); err == nil {
				af = existing.Clone().(*syntax.Dict)
				r := ref
				afRef = &r
			}
		} else if existing, isDict := rawAF.(*syntax.Dict); isDict {
			af = existing.Clone().(*syntax.Dict)
		}
	}
	if af == nil {
		af = syntax.NewDict()
	}
	var fields *syntax.Array
	if rawFields, ok := af.Get("Fields"); ok {
		if existing, err := d.store.ResolveAs[*syntax.Array](rawFields); err == nil {
			fields = existing.Clone().(*syntax.Array)
		}
	}
	if fields == nil {
		fields = syntax.NewArray()
	}
	fields.Append(widgetRef)
	af.Set("Fields", fields)
	if afRef != nil {
		d.store.Set(afRef.Num, af)
		rootCopy.Set("AcroForm", *afRef)
	} else {
		rootCopy.Set("AcroForm", d.store.Alloc(af))
	}
	d.store.Set(d.rootRef.Num, rootCopy)
	return nil
}

func (d *Document) resolveWidgetNormalAppearance(fd *syntax.Dict) syntax.IndirectRef {
	ap, err := d.store.DictFieldAs[*syntax.Dict](fd, "AP")
	if err != nil {
		return syntax.IndirectRef{}
	}
	nObj, ok := ap.Get("N")
	if !ok {
		return syntax.IndirectRef{}
	}
	if ref, isRef := nObj.(syntax.IndirectRef); isRef {
		if _, err := d.store.GetObjectAs[*syntax.Stream](ref); err == nil {
			return ref
		}
	}
	if subDict, err := d.store.ResolveAs[*syntax.Dict](nObj); err == nil {
		state := syntax.Name("Off")
		if as, ok := fd.GetAs[syntax.Name]("AS"); ok {
			state = as
		} else if v, ok := fd.GetAs[syntax.Name]("V"); ok {
			state = v
		}
		if stObj, ok := subDict.Get(state); ok {
			if ref, isRef := stObj.(syntax.IndirectRef); isRef {
				return ref
			}
		}
	}
	return syntax.IndirectRef{}
}

func (d *Document) buildTextFieldAppearance(rect [4]float64, text string) (syntax.IndirectRef, error) {
	w := math.Abs(rect[2] - rect[0])
	h := math.Abs(rect[3] - rect[1])
	if w <= 0 {
		w = 120
	}
	if h <= 0 {
		h = 20
	}
	fontSize := math.Min(11.0, h*0.65)
	if fontSize < 6 {
		fontSize = 6
	}
	y := (h - fontSize) / 2

	fontDict := syntax.NewDict()
	fontDict.Set("Type", syntax.Name("Font"))
	fontDict.Set("Subtype", syntax.Name("Type1"))
	fontDict.Set("BaseFont", syntax.Name("Helvetica"))
	fontDict.Set("Encoding", syntax.Name("WinAnsiEncoding"))
	fonts := syntax.NewDict()
	fonts.Set("Helv", d.store.Alloc(fontDict))
	res := syntax.NewDict()
	res.Set("Font", fonts)

	var ops bytes.Buffer
	fmt.Fprintf(&ops, "q\n0.98 0.98 0.98 rg\n0 0 %.2f %.2f re f\n0.4 0.4 0.4 RG\n0.5 w\n0.25 0.25 %.2f %.2f re S\n", w, h, w-0.5, h-0.5)
	fmt.Fprintf(&ops, "BT\n0 0 0 rg\n/Helv %.2f Tf\n1 0 0 1 4 %.2f Tm\n", fontSize, y)
	syntax.NewLiteralString(encodeWinAnsi(text)).Encode(&ops)
	ops.WriteString(" Tj\nET\nQ\n")

	flated, err := syntax.EncodeFlate(ops.Bytes())
	if err != nil {
		return syntax.IndirectRef{}, err
	}
	fd := syntax.NewDict()
	fd.Set("Type", syntax.Name("XObject"))
	fd.Set("Subtype", syntax.Name("Form"))
	fd.Set("FormType", syntax.Int(1))
	fd.Set("BBox", syntax.NewArray(syntax.Int(0), syntax.Int(0), syntax.Real(w), syntax.Real(h)))
	fd.Set("Resources", res)
	fd.Set("Filter", syntax.Name("FlateDecode"))
	return d.store.Alloc(syntax.NewStream(fd, flated)), nil
}

func (d *Document) buildCheckboxAppearances(rect [4]float64) (onRef, offRef syntax.IndirectRef, err error) {
	w := math.Abs(rect[2] - rect[0])
	h := math.Abs(rect[3] - rect[1])
	if w <= 0 {
		w = 14
	}
	if h <= 0 {
		h = 14
	}

	makeBox := func(checked bool) (syntax.IndirectRef, error) {
		var ops bytes.Buffer
		fmt.Fprintf(&ops, "q\n1 1 1 rg\n0 0 %.2f %.2f re f\n0.2 0.2 0.2 RG\n1 w\n0.5 0.5 %.2f %.2f re S\n", w, h, w-1, h-1)
		if checked {
			fmt.Fprintf(&ops, "1.5 w\n%.2f %.2f m %.2f %.2f l %.2f %.2f l S\n",
				w*0.2, h*0.5, w*0.42, h*0.22, w*0.82, h*0.78)
		}
		ops.WriteString("Q\n")
		flated, err := syntax.EncodeFlate(ops.Bytes())
		if err != nil {
			return syntax.IndirectRef{}, err
		}
		fd := syntax.NewDict()
		fd.Set("Type", syntax.Name("XObject"))
		fd.Set("Subtype", syntax.Name("Form"))
		fd.Set("FormType", syntax.Int(1))
		fd.Set("BBox", syntax.NewArray(syntax.Int(0), syntax.Int(0), syntax.Real(w), syntax.Real(h)))
		fd.Set("Resources", syntax.NewDict())
		fd.Set("Filter", syntax.Name("FlateDecode"))
		return d.store.Alloc(syntax.NewStream(fd, flated)), nil
	}

	onRef, err = makeBox(true)
	if err != nil {
		return syntax.IndirectRef{}, syntax.IndirectRef{}, err
	}
	offRef, err = makeBox(false)
	return onRef, offRef, err
}

func (d *Document) findWidgetPageIndex(fd *syntax.Dict) int {
	if pRef, ok := fd.GetAs[syntax.IndirectRef]("P"); ok {
		for idx, pr := range d.pageRefs {
			if pr.Num == pRef.Num {
				return idx
			}
		}
	}
	return -1
}

func readRect(store *syntax.Store, d *syntax.Dict) ([4]float64, bool) {
	arr, err := store.DictFieldAs[*syntax.Array](d, "Rect")
	if err != nil || arr.Len() != 4 {
		return [4]float64{}, false
	}
	var out [4]float64
	for i := 0; i < 4; i++ {
		v, ok := syntax.Number(arr.Items[i])
		if !ok {
			return [4]float64{}, false
		}
		out[i] = v
	}
	return out, true
}

func parseCheckboxBool(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "yes", "on", "1", "checked":
		return true
	default:
		return false
	}
}
