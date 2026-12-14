// Package security audits and sanitizes PDF documents against embedded
// scripts (JavaScript), automatic actions (/OpenAction, /AA), telemetry /
// canary tracking beacons (/URI, /SubmitForm, /GoToR, external /F streams),
// executable launchers (/Launch), XFA dynamic forms, RichMedia, and embedded
// files per ISO 32000-2.
package security

import (
	"fmt"
	"slices"
	"strings"

	"github.com/smartcard-go/pdf/syntax"
)

// Severity ranks the risk level of an audit finding.
type Severity int

const (
	SeverityInfo Severity = iota
	SeverityMedium
	SeverityHigh
)

// String returns a human-readable severity label.
func (s Severity) String() string {
	switch s {
	case SeverityHigh:
		return "HIGH"
	case SeverityMedium:
		return "MEDIUM"
	default:
		return "INFO"
	}
}

// Kind classifies a PDF active-content or telemetry vector.
type Kind string

const (
	KindJavaScript       Kind = "javascript"
	KindLaunch           Kind = "launch"
	KindOpenAction       Kind = "open-action"
	KindAdditionalAction Kind = "additional-action"
	KindXFA              Kind = "xfa"
	KindFormExfiltration Kind = "form-exfiltration"
	KindRemoteGoTo       Kind = "remote-goto"
	KindExternalStream   Kind = "external-stream"
	KindRichMedia        Kind = "rich-media"
	KindEmbeddedFile     Kind = "embedded-file"
	KindTelemetryURI     Kind = "uri"
)

// Finding describes a single active-content or telemetry vector discovered in a PDF.
type Finding struct {
	ObjectNum int
	Severity  Severity
	Kind      Kind
	Location  string
	Detail    string
}

// String formats f as a single diagnostic line.
func (f Finding) String() string {
	if f.Detail != "" {
		return fmt.Sprintf("[%s] obj %d %s (%s): %s", f.Severity, f.ObjectNum, f.Kind, f.Location, f.Detail)
	}
	return fmt.Sprintf("[%s] obj %d %s (%s)", f.Severity, f.ObjectNum, f.Kind, f.Location)
}

// Audit inspects every live indirect object in store and returns all detected
// active-content, script, telemetry, and external-reference findings in
// deterministic order.
func Audit(store *syntax.Store) ([]Finding, error) {
	if store == nil {
		return nil, nil
	}

	nums := liveObjectNumbers(store)
	var findings []Finding
	for _, num := range nums {
		obj, err := store.GetObject(syntax.IndirectRef{Num: num, Gen: 0})
		if err != nil {
			continue
		}
		auditObject(store, num, "", obj, &findings)
	}

	slices.SortFunc(findings, func(a, b Finding) int {
		if a.Severity != b.Severity {
			return int(b.Severity) - int(a.Severity) // HIGH first
		}
		if a.ObjectNum != b.ObjectNum {
			return a.ObjectNum - b.ObjectNum
		}
		if a.Kind != b.Kind {
			return strings.Compare(string(a.Kind), string(b.Kind))
		}
		return strings.Compare(a.Location, b.Location)
	})
	return findings, nil
}

// HasActiveContent reports whether findings contains any High or Medium
// security findings (excluding informational static navigation destinations).
func HasActiveContent(findings []Finding) bool {
	for _, f := range findings {
		if f.Severity >= SeverityMedium {
			return true
		}
	}
	return false
}

func liveObjectNumbers(store *syntax.Store) []int {
	seen := make(map[int]bool)
	for num, entry := range store.XRef {
		if !entry.InUse || store.Deleted[num] {
			continue
		}
		if store.EncryptRef != nil && num == store.EncryptRef.Num {
			continue
		}
		seen[num] = true
	}
	for num := range store.Modified {
		if store.Deleted[num] {
			continue
		}
		seen[num] = true
	}
	nums := make([]int, 0, len(seen))
	for num := range seen {
		if num > 0 {
			nums = append(nums, num)
		}
	}
	slices.Sort(nums)
	return nums
}

func auditObject(store *syntax.Store, objNum int, path string, obj syntax.Object, out *[]Finding) {
	switch v := obj.(type) {
	case *syntax.Stream:
		auditStreamDict(objNum, path, v.Dict, out)
		auditDict(store, objNum, path, v.Dict, out)
	case *syntax.Dict:
		auditDict(store, objNum, path, v, out)
	case *syntax.Array:
		for i, item := range v.Items {
			auditObject(store, objNum, fmt.Sprintf("%s[%d]", path, i), item, out)
		}
	}
}

func auditStreamDict(objNum int, path string, d *syntax.Dict, out *[]Finding) {
	if d == nil {
		return
	}
	// ISO 32000-2 §7.3.8.2: /F, /FFilter, /FDecodeParms fetch external files/UNC paths on render!
	if fObj, ok := d.Get("F"); ok {
		detail := summarizeObj(fObj)
		*out = append(*out, Finding{
			ObjectNum: objNum,
			Severity:  SeverityHigh,
			Kind:      KindExternalStream,
			Location:  joinPath(path, "/F"),
			Detail:    "external stream file specification: " + detail,
		})
	}
	if uObj, ok := d.Get("URL"); ok {
		*out = append(*out, Finding{
			ObjectNum: objNum,
			Severity:  SeverityHigh,
			Kind:      KindExternalStream,
			Location:  joinPath(path, "/URL"),
			Detail:    "external stream URL: " + summarizeObj(uObj),
		})
	}
}

func auditDict(store *syntax.Store, objNum int, path string, d *syntax.Dict, out *[]Finding) {
	if d == nil {
		return
	}

	// 1. Action dictionaries (/S <ActionType>).
	if sName, ok := d.GetAs[syntax.Name]("S"); ok {
		switch sName {
		case "JavaScript":
			*out = append(*out, Finding{
				ObjectNum: objNum,
				Severity:  SeverityHigh,
				Kind:      KindJavaScript,
				Location:  joinPath(path, "/S /JavaScript"),
				Detail:    "JavaScript action",
			})
		case "Launch":
			*out = append(*out, Finding{
				ObjectNum: objNum,
				Severity:  SeverityHigh,
				Kind:      KindLaunch,
				Location:  joinPath(path, "/S /Launch"),
				Detail:    "external application launch action",
			})
		case "SubmitForm", "ImportData":
			detail := string(sName)
			if fObj, ok := d.Get("F"); ok {
				detail += " -> " + summarizeObj(fObj)
			}
			*out = append(*out, Finding{
				ObjectNum: objNum,
				Severity:  SeverityHigh,
				Kind:      KindFormExfiltration,
				Location:  joinPath(path, "/S /"+string(sName)),
				Detail:    detail,
			})
		case "GoToR", "GoToE", "GoToDp":
			detail := string(sName)
			if fObj, ok := d.Get("F"); ok {
				detail += " -> " + summarizeObj(fObj)
			}
			*out = append(*out, Finding{
				ObjectNum: objNum,
				Severity:  SeverityHigh,
				Kind:      KindRemoteGoTo,
				Location:  joinPath(path, "/S /"+string(sName)),
				Detail:    detail,
			})
		case "URI":
			detail := ""
			if u, ok := d.GetAs[syntax.String]("URI"); ok {
				detail = u.Text()
			}
			*out = append(*out, Finding{
				ObjectNum: objNum,
				Severity:  SeverityMedium,
				Kind:      KindTelemetryURI,
				Location:  joinPath(path, "/S /URI"),
				Detail:    detail,
			})
		case "Rendition", "Sound", "Movie", "RichMediaExecute":
			*out = append(*out, Finding{
				ObjectNum: objNum,
				Severity:  SeverityMedium,
				Kind:      KindRichMedia,
				Location:  joinPath(path, "/S /"+string(sName)),
				Detail:    "multimedia/scripted rendition action",
			})
		}
	}

	// 2. Direct /JS key (even if /S /JavaScript is omitted).
	if d.Has("JS") {
		if sName, ok := d.GetAs[syntax.Name]("S"); !ok || sName != "JavaScript" {
			*out = append(*out, Finding{
				ObjectNum: objNum,
				Severity:  SeverityHigh,
				Kind:      KindJavaScript,
				Location:  joinPath(path, "/JS"),
				Detail:    "JavaScript payload",
			})
		}
	}

	// 3. Catalog /OpenAction (executes immediately when document is opened!).
	if rawOA, ok := d.Get("OpenAction"); ok {
		resolved, _ := store.Resolve(rawOA)
		if _, isArr := resolved.(*syntax.Array); isArr {
			// Static page destination array [pageRef /Fit] — informational only.
			*out = append(*out, Finding{
				ObjectNum: objNum,
				Severity:  SeverityInfo,
				Kind:      KindOpenAction,
				Location:  joinPath(path, "/OpenAction"),
				Detail:    "static initial page destination",
			})
		} else {
			*out = append(*out, Finding{
				ObjectNum: objNum,
				Severity:  SeverityHigh,
				Kind:      KindOpenAction,
				Location:  joinPath(path, "/OpenAction"),
				Detail:    "automatic action executed on document open",
			})
		}
	}

	// 4. Additional Actions (/AA) on Catalog, Pages, Annotations, or Form fields.
	if d.Has("AA") {
		*out = append(*out, Finding{
			ObjectNum: objNum,
			Severity:  SeverityHigh,
			Kind:      KindAdditionalAction,
			Location:  joinPath(path, "/AA"),
			Detail:    "event-triggered additional actions (open/close/page/print/save)",
		})
	}

	// 5. /AcroForm /XFA dynamic XML forms.
	if d.Has("XFA") {
		*out = append(*out, Finding{
			ObjectNum: objNum,
			Severity:  SeverityHigh,
			Kind:      KindXFA,
			Location:  joinPath(path, "/XFA"),
			Detail:    "dynamic XFA XML form payload",
		})
	}

	// 6. /Names dictionary trees: /JavaScript and /EmbeddedFiles.
	if d.Has("JavaScript") {
		*out = append(*out, Finding{
			ObjectNum: objNum,
			Severity:  SeverityHigh,
			Kind:      KindJavaScript,
			Location:  joinPath(path, "/JavaScript"),
			Detail:    "document-level JavaScript name tree",
		})
	}
	if d.Has("EmbeddedFiles") {
		*out = append(*out, Finding{
			ObjectNum: objNum,
			Severity:  SeverityMedium,
			Kind:      KindEmbeddedFile,
			Location:  joinPath(path, "/EmbeddedFiles"),
			Detail:    "embedded file attachments name tree",
		})
	}
	if d.Has("EF") {
		*out = append(*out, Finding{
			ObjectNum: objNum,
			Severity:  SeverityMedium,
			Kind:      KindEmbeddedFile,
			Location:  joinPath(path, "/EF"),
			Detail:    "embedded file stream specification",
		})
	}

	// 7. Dangerous annotation subtypes & external XObject /Ref.
	if sub, ok := d.GetAs[syntax.Name]("Subtype"); ok {
		switch sub {
		case "RichMedia", "3D", "Movie", "Sound", "Screen":
			*out = append(*out, Finding{
				ObjectNum: objNum,
				Severity:  SeverityMedium,
				Kind:      KindRichMedia,
				Location:  joinPath(path, "/Subtype /"+string(sub)),
				Detail:    "active multimedia annotation",
			})
		case "FileAttachment":
			*out = append(*out, Finding{
				ObjectNum: objNum,
				Severity:  SeverityMedium,
				Kind:      KindEmbeddedFile,
				Location:  joinPath(path, "/Subtype /FileAttachment"),
				Detail:    "file attachment annotation",
			})
		}
	}
	if d.Has("Ref") {
		// External Form XObject reference (ISO 32000-2 §8.10.4 Reference XObjects).
		if refDict, ok := d.GetAs[*syntax.Dict]("Ref"); ok && refDict.Has("F") {
			*out = append(*out, Finding{
				ObjectNum: objNum,
				Severity:  SeverityHigh,
				Kind:      KindExternalStream,
				Location:  joinPath(path, "/Ref"),
				Detail:    "external reference XObject",
			})
		}
	}

	// Recurse into direct child values (indirect refs are audited at their own object number).
	for _, k := range d.Keys() {
		val, _ := d.Get(k)
		if _, isRef := val.(syntax.IndirectRef); isRef {
			continue
		}
		auditObject(store, objNum, joinPath(path, "/"+string(k)), val, out)
	}
}

func joinPath(base, elem string) string {
	if base == "" {
		return elem
	}
	return base + elem
}

func summarizeObj(obj syntax.Object) string {
	switch v := obj.(type) {
	case syntax.String:
		return v.Text()
	case *syntax.Dict:
		for _, k := range []syntax.Name{"UF", "F", "URI"} {
			if s, ok := v.GetAs[syntax.String](k); ok {
				return s.Text()
			}
		}
		return "<<dict>>"
	case syntax.IndirectRef:
		return fmt.Sprintf("ref %d %d R", v.Num, v.Gen)
	default:
		return fmt.Sprintf("%T", obj)
	}
}
