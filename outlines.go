package pdf

import (
	"fmt"

	"github.com/smartcard-go/pdf/syntax"
)

// OutlineItem represents a bookmark entry in a PDF document's /Outlines tree
// (ISO 32000-2 §12.3.3).
type OutlineItem struct {
	Title     string
	PageIndex int // 0-based page index (-1 if destination has no explicit page)
	Children  []OutlineItem
}

// Outlines reads the document's bookmark (/Outlines) hierarchy.
func (d *Document) Outlines() ([]OutlineItem, error) {
	root, err := d.store.GetObjectAs[*syntax.Dict](d.rootRef)
	if err != nil {
		return nil, err
	}
	if !root.Has("Outlines") {
		return nil, nil
	}
	outlinesDict, err := d.store.DictFieldAs[*syntax.Dict](root, "Outlines")
	if err != nil {
		return nil, nil
	}
	firstRef, ok := outlinesDict.GetAs[syntax.IndirectRef]("First")
	if !ok {
		return nil, nil
	}
	visited := make(map[int]bool)
	return d.walkOutlineSiblings(firstRef, visited), nil
}

func (d *Document) walkOutlineSiblings(ref syntax.IndirectRef, visited map[int]bool) []OutlineItem {
	var items []OutlineItem
	cur := ref
	for cur.Num > 0 && !visited[cur.Num] {
		visited[cur.Num] = true
		dict, err := d.store.GetObjectAs[*syntax.Dict](cur)
		if err != nil {
			break
		}
		item := OutlineItem{PageIndex: -1}
		if title, ok := dict.GetAs[syntax.String]("Title"); ok {
			item.Title = title.Text()
		}
		item.PageIndex = d.resolveOutlinePage(dict)
		if childRef, ok := dict.GetAs[syntax.IndirectRef]("First"); ok {
			item.Children = d.walkOutlineSiblings(childRef, visited)
		}
		items = append(items, item)

		next, ok := dict.GetAs[syntax.IndirectRef]("Next")
		if !ok {
			break
		}
		cur = next
	}
	return items
}

func (d *Document) resolveOutlinePage(dict *syntax.Dict) int {
	if destObj, ok := dict.Get("Dest"); ok {
		if idx := d.destToPageIndex(destObj); idx >= 0 {
			return idx
		}
	}
	if actObj, ok := dict.Get("A"); ok {
		if act, err := d.store.ResolveAs[*syntax.Dict](actObj); err == nil {
			if s, ok := act.GetAs[syntax.Name]("S"); ok && s == "GoTo" {
				if dObj, ok := act.Get("D"); ok {
					return d.destToPageIndex(dObj)
				}
			}
		}
	}
	return -1
}

func (d *Document) destToPageIndex(destObj syntax.Object) int {
	arr, err := d.store.ResolveAs[*syntax.Array](destObj)
	if err != nil || arr.Len() == 0 {
		return -1
	}
	pRef, ok := arr.AtAs[syntax.IndirectRef](0)
	if !ok {
		return -1
	}
	for idx, r := range d.pageRefs {
		if r.Num == pRef.Num {
			return idx
		}
	}
	return -1
}

// SetOutlines replaces the document's /Outlines bookmark hierarchy with items.
// Passing an empty slice removes /Outlines from the Catalog.
func (d *Document) SetOutlines(items []OutlineItem) error {
	root, err := d.store.GetObjectAs[*syntax.Dict](d.rootRef)
	if err != nil {
		return err
	}
	rootCopy := root.Clone().(*syntax.Dict)
	if len(items) == 0 {
		rootCopy.Delete("Outlines")
		d.store.Set(d.rootRef.Num, rootCopy)
		return nil
	}

	outlinesDict := syntax.NewDict()
	outlinesDict.Set("Type", syntax.Name("Outlines"))
	outlinesRef := d.store.Alloc(outlinesDict)

	firstRef, lastRef, totalCount, err := d.buildOutlineLevel(outlinesRef, items)
	if err != nil {
		return err
	}
	outlinesDict.Set("First", firstRef)
	outlinesDict.Set("Last", lastRef)
	outlinesDict.Set("Count", syntax.Int(totalCount))
	d.store.Set(outlinesRef.Num, outlinesDict)

	rootCopy.Set("Outlines", outlinesRef)
	d.store.Set(d.rootRef.Num, rootCopy)
	return nil
}

func (d *Document) buildOutlineLevel(parentRef syntax.IndirectRef, items []OutlineItem) (firstRef, lastRef syntax.IndirectRef, totalCount int, err error) {
	refs := make([]syntax.IndirectRef, len(items))
	dicts := make([]*syntax.Dict, len(items))

	for i, it := range items {
		if it.PageIndex >= len(d.pageRefs) {
			return syntax.IndirectRef{}, syntax.IndirectRef{}, 0, fmt.Errorf("pdf: outline %q references out-of-range page %d", it.Title, it.PageIndex)
		}
		dict := syntax.NewDict()
		dict.Set("Title", syntax.EncodeTextString(it.Title))
		dict.Set("Parent", parentRef)
		if it.PageIndex >= 0 {
			dict.Set("Dest", syntax.NewArray(d.pageRefs[it.PageIndex], syntax.Name("Fit")))
		}
		dicts[i] = dict
		refs[i] = d.store.Alloc(dict)
	}

	for i, it := range items {
		if i > 0 {
			dicts[i].Set("Prev", refs[i-1])
		}
		if i+1 < len(items) {
			dicts[i].Set("Next", refs[i+1])
		}
		totalCount++
		if len(it.Children) > 0 {
			cFirst, cLast, cCount, err := d.buildOutlineLevel(refs[i], it.Children)
			if err != nil {
				return syntax.IndirectRef{}, syntax.IndirectRef{}, 0, err
			}
			dicts[i].Set("First", cFirst)
			dicts[i].Set("Last", cLast)
			dicts[i].Set("Count", syntax.Int(cCount))
			totalCount += cCount
		}
		d.store.Set(refs[i].Num, dicts[i])
	}

	return refs[0], refs[len(refs)-1], totalCount, nil
}
