package pdf

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/smartcard-go/pdf/sign"
	"github.com/smartcard-go/pdf/syntax"
)

// Metadata holds standard PDF Document Information Dictionary fields (ISO 32000-2 §14.3.3).
type Metadata struct {
	Title        string
	Author       string
	Subject      string
	Keywords     string
	Creator      string
	Producer     string
	CreationDate time.Time
	ModDate      time.Time
}

// Metadata reads the document's /Info dictionary.
func (d *Document) Metadata() (Metadata, error) {
	if !d.store.Trailer.Has("Info") {
		return Metadata{}, nil
	}
	info, err := d.store.DictFieldAs[*syntax.Dict](d.store.Trailer, "Info")
	if err != nil {
		return Metadata{}, err
	}
	var m Metadata
	if s, ok := info.GetAs[syntax.String]("Title"); ok {
		m.Title = s.Text()
	}
	if s, ok := info.GetAs[syntax.String]("Author"); ok {
		m.Author = s.Text()
	}
	if s, ok := info.GetAs[syntax.String]("Subject"); ok {
		m.Subject = s.Text()
	}
	if s, ok := info.GetAs[syntax.String]("Keywords"); ok {
		m.Keywords = s.Text()
	}
	if s, ok := info.GetAs[syntax.String]("Creator"); ok {
		m.Creator = s.Text()
	}
	if s, ok := info.GetAs[syntax.String]("Producer"); ok {
		m.Producer = s.Text()
	}
	if s, ok := info.GetAs[syntax.String]("CreationDate"); ok {
		if t, err := ParsePDFDate(s.Text()); err == nil {
			m.CreationDate = t
		}
	}
	if s, ok := info.GetAs[syntax.String]("ModDate"); ok {
		if t, err := ParsePDFDate(s.Text()); err == nil {
			m.ModDate = t
		}
	}
	return m, nil
}

// SetMetadata updates (or creates) the document's /Info dictionary.
func (d *Document) SetMetadata(m Metadata) error {
	var (
		info    *syntax.Dict
		infoRef *syntax.IndirectRef
	)
	if ref, ok := d.store.Trailer.GetAs[syntax.IndirectRef]("Info"); ok {
		if existing, err := d.store.GetObjectAs[*syntax.Dict](ref); err == nil {
			info = existing.Clone().(*syntax.Dict)
			r := ref
			infoRef = &r
		}
	}
	if info == nil {
		info = syntax.NewDict()
	}
	setOrDel := func(key syntax.Name, val string) {
		if val == "" {
			info.Delete(key)
		} else {
			info.Set(key, syntax.EncodeTextString(val))
		}
	}
	setOrDel("Title", m.Title)
	setOrDel("Author", m.Author)
	setOrDel("Subject", m.Subject)
	setOrDel("Keywords", m.Keywords)
	setOrDel("Creator", m.Creator)
	setOrDel("Producer", m.Producer)
	if !m.CreationDate.IsZero() {
		info.Set("CreationDate", syntax.NewLiteralString([]byte(sign.FormatPDFDate(m.CreationDate))))
	}
	if !m.ModDate.IsZero() {
		info.Set("ModDate", syntax.NewLiteralString([]byte(sign.FormatPDFDate(m.ModDate))))
	}

	if infoRef != nil {
		d.store.Set(infoRef.Num, info)
	} else {
		ref := d.store.Alloc(info)
		d.store.Trailer.Set("Info", ref)
	}
	return nil
}

// ParsePDFDate parses an ISO 32000-2 §7.9.4 PDF date string (D:YYYYMMDDHHmmSSOHH'mm').
func ParsePDFDate(s string) (time.Time, error) {
	s = strings.TrimSpace(strings.TrimPrefix(s, "D:"))
	if len(s) < 4 {
		return time.Time{}, fmt.Errorf("pdf: invalid date %q", s)
	}
	year, err := strconv.Atoi(s[0:4])
	if err != nil {
		return time.Time{}, err
	}
	month, day, hour, minute, sec := 1, 1, 0, 0, 0
	parse2 := func(pos int, dst *int) int {
		if pos+2 <= len(s) {
			if v, err := strconv.Atoi(s[pos : pos+2]); err == nil {
				*dst = v
				return pos + 2
			}
		}
		return pos
	}
	pos := 4
	pos = parse2(pos, &month)
	pos = parse2(pos, &day)
	pos = parse2(pos, &hour)
	pos = parse2(pos, &minute)
	pos = parse2(pos, &sec)

	loc := time.UTC
	if pos < len(s) {
		switch s[pos] {
		case 'Z', 'z':
			loc = time.UTC
		case '+', '-':
			signDir := 1
			if s[pos] == '-' {
				signDir = -1
			}
			tz := strings.ReplaceAll(s[pos+1:], "'", "")
			tzH, tzM := 0, 0
			if len(tz) >= 2 {
				tzH, _ = strconv.Atoi(tz[:2])
			}
			if len(tz) >= 4 {
				tzM, _ = strconv.Atoi(tz[2:4])
			}
			loc = time.FixedZone("", signDir*(tzH*3600+tzM*60))
		}
	}
	return time.Date(year, time.Month(month), day, hour, minute, sec, 0, loc), nil
}
