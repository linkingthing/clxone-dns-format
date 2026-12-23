package format

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
)

// domainlib.snap (next/schema/06_domainlib.md). The on-disk structs below
// mirror src/clxg_domainlib.h; encoding/binary writes them packed and writes
// zeros for the blank padding fields, so their binary.Size is the C sizeof.

const (
	DLSectionInfo       uint32 = 1
	DLSectionStrings    uint32 = 2
	DLSectionBlob       uint32 = 3
	DLSectionCategories uint32 = 4
	DLSectionExactIndex uint32 = 5
	DLSectionWildIndex  uint32 = 6
	DLSectionEntries    uint32 = 7
	DLSectionTsigRules  uint32 = 8
	DLSectionTsigConds  uint32 = 9
	DLSectionPSLIndex   uint32 = 10
)

// Tunnel signature condition operators and charsets (06_domainlib.md 8).
const (
	TsigOpEqual  uint8 = 1
	TsigOpPrefix uint8 = 2
	TsigOpSuffix uint8 = 3
	TsigOpSubstr uint8 = 4
	TsigOpNone   uint8 = 5

	TsigCharsetMax uint8 = 5
)

// Public suffix rule kinds (06_domainlib.md 9).
const (
	PSLNormal    uint8 = 1
	PSLWildcard  uint8 = 2
	PSLException uint8 = 3
)

type DLInfo struct {
	ExactSlots    uint32
	WildSlots     uint32
	ExactHashSeed uint32
	WildHashSeed  uint32
	EntryCount    uint32
	CategoryCount uint32
	PSLSlots      uint32
	PSLHashSeed   uint32
}

type DLCategoryRec struct {
	ID          uint16
	IsMalicious uint8
	_           uint8
	_           uint32
	Name        Str
}

type DLSlot struct {
	Hash    uint64
	NameOff uint32
	NameLen uint16
	_       uint16
	Entry   uint32
	_       uint32
}

type DLEntry struct {
	Category      uint16
	ExemptModules uint8
	_             uint8
	_             uint32
}

type DLTsigRuleRec struct {
	ID        uint32
	CondFirst uint16
	CondCount uint16
	Qtypes    [6]uint16
	Flags     uint16
	_         uint16
	Tool      Str
	Source    Str
}

type DLTsigCondRec struct {
	Label   uint8
	Op      uint8
	Charset uint8
	MinLen  uint8
	MaxLen  uint8
	TextLen uint8
	_       uint16
	TextOff uint32
	_       uint32
}

type DLPSLSlot struct {
	Hash    uint64
	NameOff uint32
	NameLen uint16
	Kind    uint8
	_       uint8
}

// Str is struct clxg_str: a reference into the STRINGS section.
type Str struct {
	Off uint32
	Len uint32
}

// DomainLib is what the agent hands to BuildDomainLib.
type DomainLib struct {
	Categories []DLCategory
	// Names: public domains (with category) and domain exemptions (with
	// module bits). "*.x" is a wildcard for the subdomains of x. The same
	// name may appear several times; the entries are merged.
	Names     []DLName
	TsigRules []TsigRule
	PSL       []PSLRule
	// Hash seeds; any value works, the agent picks them at random so that
	// an attacker cannot aim names at one probe chain.
	ExactSeed, WildSeed, PSLSeed uint32
}

type DLCategory struct {
	ID        uint16 // 1..511
	Malicious bool
	Name      string
}

type DLName struct {
	Name     string
	Category uint16
	Exempt   uint8
}

type TsigRule struct {
	ID     uint32
	Qtypes []uint16
	Flags  uint16
	Tool   string
	Source string
	Conds  []TsigCond
}

type TsigCond struct {
	Label   uint8 // 1-based from the left, 0 = any label
	Op      uint8
	Charset uint8
	MinLen  uint8
	MaxLen  uint8
	Text    string
}

// PSLRule is one rule of public_suffix_list.dat: Name without the "*." or
// "!" marker, in A-label form.
type PSLRule struct {
	Name string
	Kind uint8
}

// NameToWire converts a text name to lower-case uncompressed wire format.
// A trailing dot is accepted and ignored; the root name is not accepted.
func NameToWire(name string) ([]byte, error) {
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if n == "" {
		return nil, fmt.Errorf("empty name")
	}
	var out []byte
	for _, l := range strings.Split(n, ".") {
		if len(l) == 0 || len(l) > 63 {
			return nil, fmt.Errorf("%q: bad label length", name)
		}
		for i := 0; i < len(l); i++ {
			if l[i] <= ' ' || l[i] >= 0x7f {
				return nil, fmt.Errorf("%q: non-ASCII or control byte (use the A-label form)", name)
			}
		}
		out = append(out, byte(len(l)))
		out = append(out, l...)
	}
	out = append(out, 0)
	if len(out) > 255 {
		return nil, fmt.Errorf("%q: longer than 255 bytes", name)
	}
	return out, nil
}

// splitWildcard returns the lookup key of a name: "*.x" -> (x, true).
func splitWildcard(name string) (string, bool, error) {
	n := strings.TrimSpace(name)
	if strings.HasPrefix(n, "*.") {
		n = n[2:]
		if strings.Contains(n, "*") {
			return "", false, fmt.Errorf("%q: '*' only allowed as the first label", name)
		}
		return n, true, nil
	}
	if strings.Contains(n, "*") {
		return "", false, fmt.Errorf("%q: '*' only allowed as the first label", name)
	}
	return n, false, nil
}

// fnv1a64 is clxg_fnv1a64 (00_common.md 3.7).
func fnv1a64(seed uint32, b []byte) uint64 {
	h := uint64(0xcbf29ce484222325) ^ uint64(seed)
	for _, c := range b {
		h ^= uint64(c)
		h *= 0x100000001b3
	}
	return h
}

// slotsFor is the smallest power of two keeping the load at most 50%.
func slotsFor(n int) uint32 {
	if n > 1<<30 {
		panic(fmt.Sprintf("slotsFor: %d entries exceed the 1<<30 limit", n))
	}
	s := uint64(1)
	for s < 2*uint64(n) {
		s <<= 1
	}
	return uint32(s)
}

type pool struct {
	buf  []byte
	seen map[string]uint32
}

func newPool(lead bool) *pool {
	p := &pool{seen: map[string]uint32{}}
	if lead {
		p.buf = []byte{0} // offset 0 is the empty string
	}
	return p
}

// add stores b once and returns its offset; nul appends a terminating 0.
func (p *pool) add(b []byte, nul bool) uint32 {
	if off, ok := p.seen[string(b)]; ok {
		return off
	}
	off := uint32(len(p.buf))
	p.buf = append(p.buf, b...)
	if nul {
		p.buf = append(p.buf, 0)
	}
	p.seen[string(b)] = off
	return off
}

func (p *pool) str(s string) Str {
	if s == "" {
		return Str{}
	}
	return Str{Off: p.add([]byte(s), true), Len: uint32(len(s))}
}

// CheckTsigRule applies the generation checks of 06_domainlib.md 8.8.
func CheckTsigRule(r *TsigRule) error {
	if r.ID == 0 {
		return fmt.Errorf("rule id 0")
	}
	if len(r.Conds) < 1 || len(r.Conds) > 8 {
		return fmt.Errorf("rule %d: %d conditions, want 1..8", r.ID, len(r.Conds))
	}
	if len(r.Qtypes) > 6 {
		return fmt.Errorf("rule %d: more than 6 query types", r.ID)
	}
	seen := map[uint16]bool{}
	for _, q := range r.Qtypes {
		if q == 0 || seen[q] {
			return fmt.Errorf("rule %d: query type %d zero or repeated", r.ID, q)
		}
		seen[q] = true
	}
	for i, c := range r.Conds {
		if c.Op < TsigOpEqual || c.Op > TsigOpNone {
			return fmt.Errorf("rule %d cond %d: op %d", r.ID, i, c.Op)
		}
		if c.Charset > TsigCharsetMax {
			return fmt.Errorf("rule %d cond %d: charset %d", r.ID, i, c.Charset)
		}
		if c.Op == TsigOpNone && c.Text != "" {
			return fmt.Errorf("rule %d cond %d: text with op none", r.ID, i)
		}
		if c.Op != TsigOpNone {
			if n := len(strings.ToLower(c.Text)); n < 1 || n > 63 {
				return fmt.Errorf("rule %d cond %d: text length %d, want 1..63", r.ID, i, n)
			}
		}
		if c.MinLen != 0 && c.MaxLen != 0 && c.MinLen > c.MaxLen {
			return fmt.Errorf("rule %d cond %d: min_len > max_len", r.ID, i)
		}
	}
	return nil
}

// BuildDomainLib assembles domainlib.snap. Entries that cannot be encoded
// (bad names, bad rules) are skipped and returned as warnings, so one bad
// row never stops the whole library (06_domainlib.md 8.8).
func BuildDomainLib(lib *DomainLib, version uint64, producer string) ([]byte, []string, error) {
	var warn []string
	strs := newPool(true)
	blob := newPool(false)

	// Categories, sorted by id.
	cats := append([]DLCategory(nil), lib.Categories...)
	sort.Slice(cats, func(i, j int) bool { return cats[i].ID < cats[j].ID })
	var catBuf bytes.Buffer
	ncat := 0
	for i, c := range cats {
		if c.ID == 0 || c.ID > 511 || (i > 0 && c.ID == cats[i-1].ID) {
			warn = append(warn, fmt.Sprintf("category %d: id zero, above 511 or repeated, skipped", c.ID))
			continue
		}
		rec := DLCategoryRec{ID: c.ID, Name: strs.str(c.Name)}
		if c.Malicious {
			rec.IsMalicious = 1
		}
		binary.Write(&catBuf, binary.LittleEndian, &rec)
		ncat++
	}

	// Names: merge per (table, wire name).
	type key struct {
		wild bool
		wire string
	}
	merged := map[key]*DLEntry{}
	var order []key
	for _, n := range lib.Names {
		base, wild, err := splitWildcard(n.Name)
		if err != nil {
			warn = append(warn, err.Error())
			continue
		}
		wire, err := NameToWire(base)
		if err != nil {
			warn = append(warn, err.Error())
			continue
		}
		k := key{wild, string(wire)}
		e, ok := merged[k]
		if !ok {
			e = &DLEntry{}
			merged[k] = e
			order = append(order, k)
		}
		if n.Category != 0 {
			if e.Category != 0 && e.Category != n.Category {
				warn = append(warn, fmt.Sprintf("%q: in categories %d and %d, keeping %d", n.Name, e.Category, n.Category, e.Category))
			} else {
				e.Category = n.Category
			}
		}
		e.ExemptModules |= n.Exempt
	}
	var entBuf bytes.Buffer
	var exactKeys, wildKeys []key
	entryIdx := map[key]uint32{}
	for _, k := range order {
		entryIdx[k] = uint32(len(entryIdx))
		binary.Write(&entBuf, binary.LittleEndian, merged[k])
		if k.wild {
			wildKeys = append(wildKeys, k)
		} else {
			exactKeys = append(exactKeys, k)
		}
	}
	index := func(keys []key, seed uint32) (uint32, []byte) {
		slots := slotsFor(len(keys))
		tab := make([]DLSlot, slots)
		for _, k := range keys {
			w := []byte(k.wire)
			h := fnv1a64(seed, w)
			i := uint32(h) & (slots - 1)
			for tab[i].NameLen != 0 {
				i = (i + 1) & (slots - 1)
			}
			tab[i] = DLSlot{Hash: h, NameOff: blob.add(w, false), NameLen: uint16(len(w)), Entry: entryIdx[k]}
		}
		var b bytes.Buffer
		binary.Write(&b, binary.LittleEndian, tab)
		return slots, b.Bytes()
	}
	exactSlots, exactBuf := index(exactKeys, lib.ExactSeed)
	wildSlots, wildBuf := index(wildKeys, lib.WildSeed)

	// Public suffix rules; the same name may carry several kinds.
	type pk struct {
		wire string
		kind uint8
	}
	var psl []pk
	pseen := map[pk]bool{}
	for _, r := range lib.PSL {
		w, err := NameToWire(r.Name)
		if err != nil || r.Kind < PSLNormal || r.Kind > PSLException || strings.Contains(r.Name, "*") {
			warn = append(warn, fmt.Sprintf("public suffix rule %q kind %d skipped", r.Name, r.Kind))
			continue
		}
		k := pk{string(w), r.Kind}
		if !pseen[k] {
			pseen[k] = true
			psl = append(psl, k)
		}
	}
	pslSlots := slotsFor(len(psl))
	ptab := make([]DLPSLSlot, pslSlots)
	for _, k := range psl {
		w := []byte(k.wire)
		h := fnv1a64(lib.PSLSeed, w)
		i := uint32(h) & (pslSlots - 1)
		for ptab[i].NameLen != 0 {
			i = (i + 1) & (pslSlots - 1)
		}
		ptab[i] = DLPSLSlot{Hash: h, NameOff: blob.add(w, false), NameLen: uint16(len(w)), Kind: k.kind}
	}
	var pslBuf bytes.Buffer
	binary.Write(&pslBuf, binary.LittleEndian, ptab)

	// Tunnel signatures, in the given order (the first hit is reported).
	var ruleBuf, condBuf bytes.Buffer
	nrules, nconds := 0, 0
	ids := map[uint32]bool{}
	for i := range lib.TsigRules {
		r := &lib.TsigRules[i]
		if err := CheckTsigRule(r); err != nil {
			warn = append(warn, err.Error()+", skipped")
			continue
		}
		if ids[r.ID] {
			warn = append(warn, fmt.Sprintf("rule %d: repeated id, skipped", r.ID))
			continue
		}
		if nconds+len(r.Conds) > 0xffff {
			warn = append(warn, fmt.Sprintf("rule %d: too many conditions in the library, skipped", r.ID))
			continue
		}
		ids[r.ID] = true
		rec := DLTsigRuleRec{ID: r.ID, CondFirst: uint16(nconds), CondCount: uint16(len(r.Conds)), Flags: r.Flags,
			Tool: strs.str(r.Tool), Source: strs.str(r.Source)}
		copy(rec.Qtypes[:], r.Qtypes)
		binary.Write(&ruleBuf, binary.LittleEndian, &rec)
		for _, c := range r.Conds {
			cr := DLTsigCondRec{Label: c.Label, Op: c.Op, Charset: c.Charset, MinLen: c.MinLen, MaxLen: c.MaxLen}
			if c.Op != TsigOpNone {
				t := strings.ToLower(c.Text)
				cr.TextOff = strs.add([]byte(t), true)
				cr.TextLen = uint8(len(t))
			}
			binary.Write(&condBuf, binary.LittleEndian, &cr)
			nconds++
		}
		nrules++
	}

	info := DLInfo{
		ExactSlots: exactSlots, WildSlots: wildSlots, ExactHashSeed: lib.ExactSeed, WildHashSeed: lib.WildSeed,
		EntryCount: uint32(len(order)), CategoryCount: uint32(ncat), PSLSlots: pslSlots, PSLHashSeed: lib.PSLSeed,
	}
	var infoBuf bytes.Buffer
	binary.Write(&infoBuf, binary.LittleEndian, &info)

	b := New(FileDomainLib, 1, 0, version, producer)
	b.AddScalar(DLSectionInfo, infoBuf.Bytes())
	b.AddScalar(DLSectionStrings, strs.buf)
	b.AddScalar(DLSectionBlob, blob.buf)
	b.AddSection(DLSectionCategories, SectionRequired, SizeDLCategory, uint32(ncat), catBuf.Bytes())
	b.AddSection(DLSectionExactIndex, SectionRequired, SizeDLSlot, exactSlots, exactBuf)
	b.AddSection(DLSectionWildIndex, SectionRequired, SizeDLSlot, wildSlots, wildBuf)
	b.AddSection(DLSectionEntries, SectionRequired, SizeDLEntry, uint32(len(order)), entBuf.Bytes())
	if nrules > 0 {
		b.AddSection(DLSectionTsigRules, 0, SizeDLTsigRule, uint32(nrules), ruleBuf.Bytes())
		b.AddSection(DLSectionTsigConds, 0, SizeDLTsigCond, uint32(nconds), condBuf.Bytes())
	}
	b.AddSection(DLSectionPSLIndex, SectionRequired, SizeDLPSLSlot, pslSlots, pslBuf.Bytes())
	data, err := b.Build()
	return data, warn, err
}

// Sizes of the on-disk records, equal to the C sizeof (cross test).
const (
	SizeDLInfo     = 32
	SizeDLCategory = 16
	SizeDLSlot     = 24
	SizeDLEntry    = 8
	SizeDLTsigRule = 40
	SizeDLTsigCond = 16
	SizeDLPSLSlot  = 16
)
