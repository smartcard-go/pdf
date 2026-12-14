package security

import (
	"strings"

	"github.com/smartcard-go/pdf/syntax"
)

// SanitizeOptions controls which active-content and telemetry elements are
// stripped by Sanitize. By default (zero value), ALL scripts, automatic
// actions, telemetry URIs, launchers, XFA, RichMedia, embedded files, and
// external stream references are removed.
type SanitizeOptions struct {
	// KeepLinkURIs preserves explicit user-clicked HTTP/HTTPS /URI actions on
	// /Subtype /Link annotations (while still stripping all /OpenAction, /AA,
	// /JavaScript, /SubmitForm, /Launch, and non-http(s) URIs such as file://).
	KeepLinkURIs bool

	// KeepEmbeddedFiles preserves /EmbeddedFiles and /FileAttachment payloads.
	KeepEmbeddedFiles bool

	// KeepStaticOpenDestination preserves /OpenAction when it is a safe static
	// page destination array (e.g. [pageRef /Fit]) instead of an Action dict.
	KeepStaticOpenDestination bool
}

// SanitizeReport summarizes what Sanitize removed from a PDF.
type SanitizeReport struct {
	ObjectsModified int
	Removed         []Finding
}

// Sanitize strips active content, scripts, automatic actions, telemetry /
// phone-home actions, XFA, and external stream references from store in place.
// Signature dictionaries (/Type /Sig) and signature widgets (/FT /Sig) are
// preserved intact. Call Save / Decrypt on the Document to serialize the clean PDF.
func Sanitize(store *syntax.Store, opts SanitizeOptions) (SanitizeReport, error) {
	if store == nil {
		return SanitizeReport{}, nil
	}

	before, err := Audit(store)
	if err != nil {
		return SanitizeReport{}, err
	}

	// Identify which indirect objects are safe HTTP/HTTPS /URI actions referenced
	// strictly from /Subtype /Link annotations when opts.KeepLinkURIs is true.
	allowedLinkActions := make(map[int]bool)
	if opts.KeepLinkURIs {
		collectAllowedLinkActionRefs(store, allowedLinkActions)
	}

	nums := liveObjectNumbers(store)
	modified := 0
	for _, num := range nums {
		obj, err := store.GetObject(syntax.IndirectRef{Num: num, Gen: 0})
		if err != nil {
			continue
		}
		cleaned, changed := sanitizeObject(store, num, obj, opts, allowedLinkActions, false)
		if changed {
			store.Set(num, cleaned)
			modified++
		}
	}

	after, err := Audit(store)
	if err != nil {
		return SanitizeReport{}, err
	}

	// Compute removed findings = before - after (approximate diff by Kind+ObjectNum+Location).
	remaining := make(map[string]bool, len(after))
	for _, f := range after {
		remaining[findingKey(f)] = true
	}
	var removed []Finding
	for _, f := range before {
		if !remaining[findingKey(f)] {
			removed = append(removed, f)
		}
	}

	return SanitizeReport{
		ObjectsModified: modified,
		Removed:         removed,
	}, nil
}

func findingKey(f Finding) string {
	return string(f.Kind) + "|" + f.Location
}

func collectAllowedLinkActionRefs(store *syntax.Store, allowed map[int]bool) {
	for _, num := range liveObjectNumbers(store) {
		obj, err := store.GetObject(syntax.IndirectRef{Num: num, Gen: 0})
		if err != nil {
			continue
		}
		d, ok := obj.(*syntax.Dict)
		if !ok {
			continue
		}
		sub, _ := d.GetAs[syntax.Name]("Subtype")
		if sub != "Link" {
			continue
		}
		if ref, ok := d.GetAs[syntax.IndirectRef]("A"); ok {
			if act, err := store.GetObjectAs[*syntax.Dict](ref); err == nil && isSafeHTTPURIAction(act) {
				allowed[ref.Num] = true
			}
		}
	}
}

func isSafeHTTPURIAction(d *syntax.Dict) bool {
	if d == nil {
		return false
	}
	s, ok := d.GetAs[syntax.Name]("S")
	if !ok || s != "URI" {
		return false
	}
	u, ok := d.GetAs[syntax.String]("URI")
	if !ok {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(u.Text()))
	return strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "http://")
}

func sanitizeObject(store *syntax.Store, objNum int, obj syntax.Object, opts SanitizeOptions, allowedLinkActions map[int]bool, inLinkAnnot bool) (syntax.Object, bool) {
	switch v := obj.(type) {
	case *syntax.Stream:
		// Never strip /Contents of signature or core page streams, only external file keys /F, /FFilter, /FDecodeParms, /URL.
		dCopy := v.Dict.Clone().(*syntax.Dict)
		changed := false
		for _, k := range []syntax.Name{"F", "FFilter", "FDecodeParms", "URL"} {
			if dCopy.Has(k) {
				dCopy.Delete(k)
				changed = true
			}
		}
		dCleaned, dChanged := sanitizeDict(store, objNum, dCopy, opts, allowedLinkActions, false)
		if changed || dChanged {
			return syntax.NewStream(dCleaned, v.Data), true
		}
		return v, false

	case *syntax.Dict:
		return sanitizeDict(store, objNum, v, opts, allowedLinkActions, inLinkAnnot)

	case *syntax.Array:
		out := syntax.NewArray()
		changed := false
		for _, item := range v.Items {
			// Drop dangerous inline annotations inside /Annots arrays.
			if isDisallowedAnnot(store, item, opts) {
				changed = true
				continue
			}
			c, ch := sanitizeObject(store, objNum, item, opts, allowedLinkActions, false)
			if ch {
				changed = true
			}
			out.Append(c)
		}
		if changed {
			return out, true
		}
		return v, false

	default:
		return obj, false
	}
}

func isDisallowedAnnot(store *syntax.Store, obj syntax.Object, opts SanitizeOptions) bool {
	d, err := store.ResolveAs[*syntax.Dict](obj)
	if err != nil {
		return false
	}
	sub, ok := d.GetAs[syntax.Name]("Subtype")
	if !ok {
		return false
	}
	switch sub {
	case "RichMedia", "3D", "Movie", "Sound", "Screen":
		return true
	case "FileAttachment":
		return !opts.KeepEmbeddedFiles
	default:
		return false
	}
}

func sanitizeDict(store *syntax.Store, objNum int, d *syntax.Dict, opts SanitizeOptions, allowedLinkActions map[int]bool, inLinkAnnot bool) (*syntax.Dict, bool) {
	if d == nil {
		return nil, false
	}

	// Preserve /Type /Sig signature dictionaries verbatim so valid signatures are never corrupted.
	if typ, ok := d.GetAs[syntax.Name]("Type"); ok && typ == "Sig" {
		return d, false
	}

	// If this dictionary itself is a disallowed Action dictionary, neutralize it cleanly.
	if isDisallowedActionDict(d, objNum, opts, allowedLinkActions, inLinkAnnot) {
		return syntax.NewDict(), true
	}

	// If this dictionary itself is a disallowed annotation object (e.g. standalone RichMedia/FileAttachment), neutralize it.
	if sub, ok := d.GetAs[syntax.Name]("Subtype"); ok {
		if sub == "RichMedia" || sub == "3D" || sub == "Movie" || sub == "Sound" || sub == "Screen" ||
			(sub == "FileAttachment" && !opts.KeepEmbeddedFiles) {
			return syntax.NewDict(), true
		}
	}

	isLink := false
	if sub, ok := d.GetAs[syntax.Name]("Subtype"); ok && sub == "Link" {
		isLink = true
	}

	out := d.Clone().(*syntax.Dict)
	changed := false

	// Strip always-dangerous dictionary keys.
	stripKeys := []syntax.Name{
		"AA",
		"JS",
		"JavaScript",
		"XFA",
		"RichMediaContent",
		"RichMediaSettings",
	}
	if !opts.KeepEmbeddedFiles {
		stripKeys = append(stripKeys, "EmbeddedFiles", "EF")
	}
	for _, k := range stripKeys {
		if out.Has(k) {
			out.Delete(k)
			changed = true
		}
	}

	// Handle /OpenAction (strip all actions; optionally keep static destination arrays).
	if rawOA, ok := out.Get("OpenAction"); ok {
		keep := false
		if opts.KeepStaticOpenDestination {
			if resolved, err := store.Resolve(rawOA); err == nil {
				if _, isArr := resolved.(*syntax.Array); isArr {
					keep = true
				}
			}
		}
		if !keep {
			out.Delete("OpenAction")
			changed = true
		}
	}

	// Strip external Reference XObject /Ref.
	if refDict, ok := out.GetAs[*syntax.Dict]("Ref"); ok && refDict.Has("F") {
		out.Delete("Ref")
		changed = true
	}

	// Strip /A action references if they point to disallowed actions.
	if rawA, ok := out.Get("A"); ok {
		if actDict, err := store.ResolveAs[*syntax.Dict](rawA); err == nil {
			actNum := 0
			if r, isRef := rawA.(syntax.IndirectRef); isRef {
				actNum = r.Num
			}
			if isDisallowedActionDict(actDict, actNum, opts, allowedLinkActions, isLink) {
				out.Delete("A")
				changed = true
			}
		}
	}

	// Recurse into direct nested values (dictionaries/arrays).
	for _, k := range out.Keys() {
		val, _ := out.Get(k)
		if _, isRef := val.(syntax.IndirectRef); isRef {
			continue
		}
		childLink := isLink && k == "A"
		cleaned, ch := sanitizeObject(store, objNum, val, opts, allowedLinkActions, childLink)
		if ch {
			out.Set(k, cleaned)
			changed = true
		}
	}

	return out, changed
}

func isDisallowedActionDict(d *syntax.Dict, objNum int, opts SanitizeOptions, allowedLinkActions map[int]bool, inLinkAnnot bool) bool {
	if d == nil {
		return false
	}
	if d.Has("JS") {
		return true
	}
	s, ok := d.GetAs[syntax.Name]("S")
	if !ok {
		return false
	}
	switch s {
	case "JavaScript", "Launch", "SubmitForm", "ImportData", "GoToR", "GoToE", "GoToDp", "Rendition", "Sound", "Movie", "RichMediaExecute":
		return true
	case "URI":
		if opts.KeepLinkURIs && isSafeHTTPURIAction(d) && (inLinkAnnot || (objNum > 0 && allowedLinkActions[objNum])) {
			return false
		}
		return true
	default:
		return false
	}
}
