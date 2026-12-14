package sign

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/smartcard-go/pdf/syntax"
)

// DSSData holds PAdES-LT / LTV validation data to embed in a PDF Document
// Security Store (/DSS, ISO 32000-2 §12.8.4.3 / ETSI EN 319 142-1).
type DSSData struct {
	// Certs are DER-encoded X.509 certificates stored in /DSS /Certs.
	Certs [][]byte

	// CRLs are DER-encoded X.509 Certificate Revocation Lists stored in /DSS /CRLs.
	CRLs [][]byte

	// OCSPs are DER-encoded RFC 6960 OCSP responses stored in /DSS /OCSPs.
	OCSPs [][]byte

	// VRI maps uppercase hex SHA-1 signature /Contents keys (see [VRIKey])
	// to signature-specific validation data stored in /DSS /VRI.
	VRI map[string]VRIEntry
}

// AddCertificates appends parsed X.509 certificates to d.Certs.
func (d *DSSData) AddCertificates(certs ...*x509.Certificate) {
	for _, c := range certs {
		if c != nil && len(c.Raw) > 0 {
			d.Certs = append(d.Certs, bytes.Clone(c.Raw))
		}
	}
}

// VRIEntry holds validation-related information scoped to a single signature
// under /DSS /VRI /<SHA1-HEX> (ISO 32000-2 §12.8.4.3 Table 261).
type VRIEntry struct {
	Certs [][]byte
	CRLs  [][]byte
	OCSPs [][]byte
	TU    time.Time
}

// DSSInfo summarizes PAdES-LT / LTV validation material found in /Root /DSS.
type DSSInfo struct {
	Present    bool
	CertCount  int
	CRLCount   int
	OCSPCount  int
	VRIMatched bool
}

// VRIKey returns the uppercase hex SHA-1 digest of sigContentsDER used as the
// dictionary key under /DSS /VRI per ISO 32000-2 §12.8.4.3.
func VRIKey(sigContentsDER []byte) string {
	sum := sha1.Sum(sigContentsDER)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// AddDSS appends a byte-preserving incremental update adding (or merging into)
// the Catalog /DSS Document Security Store dictionary without invalidating any
// existing signatures.
func AddDSS(store *syntax.Store, data DSSData, enc syntax.Encryptor) ([]byte, error) {
	if store == nil {
		return nil, errors.New("pdf/sign: nil store")
	}
	if len(store.Raw) == 0 {
		var base bytes.Buffer
		if err := store.WriteFull(&base, enc); err != nil {
			return nil, fmt.Errorf("pdf/sign: serialize base PDF for DSS: %w", err)
		}
		parsed, err := syntax.Parse(base.Bytes())
		if err != nil {
			return nil, fmt.Errorf("pdf/sign: re-parse base PDF for DSS: %w", err)
		}
		store = parsed
	}

	rootRef, ok := store.Trailer.GetAs[syntax.IndirectRef]("Root")
	if !ok {
		return nil, errors.New("pdf/sign: trailer missing /Root")
	}
	rootDict, err := store.GetObjectAs[*syntax.Dict](rootRef)
	if err != nil {
		return nil, fmt.Errorf("pdf/sign: load catalog: %w", err)
	}
	rootCopy := rootDict.Clone().(*syntax.Dict)

	var dssDict *syntax.Dict
	var dssRef *syntax.IndirectRef
	if rawDSS, has := rootCopy.Get("DSS"); has {
		if ref, isRef := rawDSS.(syntax.IndirectRef); isRef {
			if existing, err := store.GetObjectAs[*syntax.Dict](ref); err == nil {
				dssDict = existing.Clone().(*syntax.Dict)
				r := ref
				dssRef = &r
			}
		} else if d, isDict := rawDSS.(*syntax.Dict); isDict {
			dssDict = d.Clone().(*syntax.Dict)
		}
	}
	if dssDict == nil {
		dssDict = syntax.NewDict()
	}
	dssDict.Set("Type", syntax.Name("DSS"))

	// Deduplicate embedded streams by SHA-256 so Certs/CRLs/OCSPs can be shared
	// cleanly between /DSS top-level arrays and /VRI entries.
	streamRefs := make(map[[32]byte]syntax.IndirectRef)
	allocStream := func(raw []byte) (syntax.IndirectRef, error) {
		sum := sha256.Sum256(raw)
		if ref, exists := streamRefs[sum]; exists {
			return ref, nil
		}
		flated, err := syntax.EncodeFlate(raw)
		if err != nil {
			return syntax.IndirectRef{}, err
		}
		d := syntax.NewDict()
		d.Set("Filter", syntax.Name("FlateDecode"))
		ref := store.Alloc(syntax.NewStream(d, flated))
		streamRefs[sum] = ref
		return ref, nil
	}

	mergeArray := func(target *syntax.Dict, key syntax.Name, items [][]byte) error {
		if len(items) == 0 {
			return nil
		}
		var arr *syntax.Array
		seen := make(map[[32]byte]bool)
		if rawArr, ok := target.Get(key); ok {
			if existing, err := store.ResolveAs[*syntax.Array](rawArr); err == nil {
				arr = existing.Clone().(*syntax.Array)
				for _, it := range arr.Items {
					if stm, err := store.ResolveAs[*syntax.Stream](it); err == nil {
						if dec, err := syntax.DecodeStream(stm, store.Resolve); err == nil {
							sum := sha256.Sum256(dec)
							seen[sum] = true
							if ref, ok := it.(syntax.IndirectRef); ok {
								streamRefs[sum] = ref
							}
						}
					}
				}
			}
		}
		if arr == nil {
			arr = syntax.NewArray()
		}
		for _, raw := range items {
			if len(raw) == 0 {
				continue
			}
			sum := sha256.Sum256(raw)
			if seen[sum] {
				continue
			}
			ref, err := allocStream(raw)
			if err != nil {
				return err
			}
			arr.Append(ref)
			seen[sum] = true
		}
		if arr.Len() > 0 {
			target.Set(key, arr)
		}
		return nil
	}

	// Collect all top-level Certs/CRLs/OCSPs (including any listed only inside VRI).
	allCerts := append([][]byte(nil), data.Certs...)
	allCRLs := append([][]byte(nil), data.CRLs...)
	allOCSPs := append([][]byte(nil), data.OCSPs...)
	for _, v := range data.VRI {
		allCerts = append(allCerts, v.Certs...)
		allCRLs = append(allCRLs, v.CRLs...)
		allOCSPs = append(allOCSPs, v.OCSPs...)
	}

	if err := mergeArray(dssDict, "Certs", allCerts); err != nil {
		return nil, err
	}
	if err := mergeArray(dssDict, "CRLs", allCRLs); err != nil {
		return nil, err
	}
	if err := mergeArray(dssDict, "OCSPs", allOCSPs); err != nil {
		return nil, err
	}

	if len(data.VRI) > 0 {
		var vriDict *syntax.Dict
		if rawVRI, ok := dssDict.Get("VRI"); ok {
			if existing, err := store.ResolveAs[*syntax.Dict](rawVRI); err == nil {
				vriDict = existing.Clone().(*syntax.Dict)
			}
		}
		if vriDict == nil {
			vriDict = syntax.NewDict()
		}
		for key, entry := range data.VRI {
			normKey := strings.ToUpper(strings.TrimSpace(key))
			if normKey == "" {
				continue
			}
			ed := syntax.NewDict()
			ed.Set("Type", syntax.Name("VRI"))
			if err := mergeArray(ed, "Cert", entry.Certs); err != nil {
				return nil, err
			}
			if err := mergeArray(ed, "CRL", entry.CRLs); err != nil {
				return nil, err
			}
			if err := mergeArray(ed, "OCSP", entry.OCSPs); err != nil {
				return nil, err
			}
			tu := entry.TU
			if tu.IsZero() {
				tu = time.Now().UTC()
			}
			ed.Set("TU", syntax.NewLiteralString([]byte(FormatPDFDate(tu))))
			vriDict.Set(syntax.Name(normKey), store.Alloc(ed))
		}
		dssDict.Set("VRI", vriDict)
	}

	if dssRef != nil {
		store.Set(dssRef.Num, dssDict)
		rootCopy.Set("DSS", *dssRef)
	} else {
		ref := store.Alloc(dssDict)
		rootCopy.Set("DSS", ref)
	}
	store.Set(rootRef.Num, rootCopy)

	var out bytes.Buffer
	if err := store.WriteIncremental(&out, enc); err != nil {
		return nil, fmt.Errorf("pdf/sign: write DSS incremental update: %w", err)
	}
	return out.Bytes(), nil
}

// InspectDSS reads the /Root /DSS dictionary from store and checks whether a
// /VRI entry matches sigContentsDER (if non-nil).
func InspectDSS(store *syntax.Store, sigContentsDER []byte) DSSInfo {
	if store == nil {
		return DSSInfo{}
	}
	rootRef, ok := store.Trailer.GetAs[syntax.IndirectRef]("Root")
	if !ok {
		return DSSInfo{}
	}
	rootDict, err := store.GetObjectAs[*syntax.Dict](rootRef)
	if err != nil || !rootDict.Has("DSS") {
		return DSSInfo{}
	}
	dss, err := store.DictFieldAs[*syntax.Dict](rootDict, "DSS")
	if err != nil {
		return DSSInfo{}
	}
	info := DSSInfo{Present: true}
	if arr, err := store.DictFieldAs[*syntax.Array](dss, "Certs"); err == nil {
		info.CertCount = arr.Len()
	}
	if arr, err := store.DictFieldAs[*syntax.Array](dss, "CRLs"); err == nil {
		info.CRLCount = arr.Len()
	}
	if arr, err := store.DictFieldAs[*syntax.Array](dss, "OCSPs"); err == nil {
		info.OCSPCount = arr.Len()
	}
	if len(sigContentsDER) > 0 && dss.Has("VRI") {
		if vri, err := store.DictFieldAs[*syntax.Dict](dss, "VRI"); err == nil {
			if vri.Has(syntax.Name(VRIKey(sigContentsDER))) {
				info.VRIMatched = true
			}
		}
	}
	return info
}
