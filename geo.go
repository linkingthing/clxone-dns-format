package format

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// geo.snap (next/schema/07_geo.md). The on-disk structs mirror
// src/clxg_geo.h; binary.Size equals the C sizeof (cross test).

const (
	GeoSectionInfo     uint32 = 1
	GeoSectionRegions  uint32 = 2
	GeoSectionV4Region uint32 = 3
	GeoSectionV6Region uint32 = 4
	GeoSectionV4ISP    uint32 = 5
	GeoSectionV6ISP    uint32 = 6
)

const (
	SizeGeoInfo   = 32
	SizeGeoRegion = 16
	SizeGeoRange4 = 16
	SizeGeoRange6 = 40
)

type GeoInfo struct {
	RegionCount   uint32
	V4RegionCount uint32
	V6RegionCount uint32
	V4ISPCount    uint32
	V6ISPCount    uint32
	_             uint32
	SourceDigest  uint64
}

type GeoRegionRec struct {
	ID [4]uint32 // continent, country, province, city
}

type GeoRange4 struct {
	Lo, Hi uint32
	Value  uint32
	_      uint32
}

type GeoRange6 struct {
	Lo, Hi [16]byte
	Value  uint32
	_      uint32
}

// GeoRegion is one row of the region table: a code path ("AS-CN-SC-CD")
// with the stable id of every level on it (0 past the deepest level) and its
// networks.
type GeoRegion struct {
	Path     string
	IDs      [4]uint32
	Networks []string
}

// GeoISP is one operator with its stable id and networks.
type GeoISP struct {
	Code     string
	ID       uint32
	Networks []string
}

func (r *GeoRegion) depth() int {
	n := 0
	for _, id := range r.IDs {
		if id != 0 {
			n++
		}
	}
	return n
}

// u128 holds an address as a number; IPv4 uses the low 32 bits.
type u128 struct{ hi, lo uint64 }

func (a u128) less(b u128) bool { return a.hi < b.hi || (a.hi == b.hi && a.lo < b.lo) }
func (a u128) inc() u128 {
	if a.lo == ^uint64(0) {
		return u128{a.hi + 1, 0}
	}
	return u128{a.hi, a.lo + 1}
}
func (a u128) dec() u128 {
	if a.lo == 0 {
		return u128{a.hi - 1, ^uint64(0)}
	}
	return u128{a.hi, a.lo - 1}
}

func addrU128(a netip.Addr) u128 {
	if a.Is4() {
		b := a.As4()
		return u128{0, uint64(binary.BigEndian.Uint32(b[:]))}
	}
	b := a.As16()
	return u128{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}
}

// prefixRange returns the first and last address of a masked prefix.
func prefixRange(p netip.Prefix) (u128, u128) {
	start := addrU128(p.Addr())
	bits := 32
	if p.Addr().Is6() {
		bits = 128
	}
	host := bits - p.Bits()
	end := start
	switch {
	case host == 0:
	case host >= 64:
		end.lo = ^uint64(0)
		end.hi |= (uint64(1) << (host - 64)) - 1
		if host == 128 {
			end.hi = ^uint64(0)
		}
	default:
		end.lo |= (uint64(1) << host) - 1
	}
	return start, end
}

type geoNet struct {
	start, end u128
	bits       int
	value      uint32
}

type geoRange struct {
	lo, hi u128
	value  uint32
}

// flatten turns nested or disjoint CIDR blocks into sorted, non-overlapping
// ranges where the longest prefix wins, then merges neighbours with the same
// value (07_geo.md 5.3). CIDR blocks never overlap partially, so one sweep
// with a stack of enclosing blocks is enough.
func flatten(nets []geoNet, max u128) []geoRange {
	sort.Slice(nets, func(i, j int) bool {
		if nets[i].start != nets[j].start {
			return nets[i].start.less(nets[j].start)
		}
		return nets[i].bits < nets[j].bits
	})
	var out []geoRange
	var stack []geoNet
	var pos u128
	done := false // pos went past the last address
	emit := func(lo, hi u128, v uint32) {
		if done || hi.less(lo) {
			return
		}
		out = append(out, geoRange{lo, hi, v})
	}
	pop := func() {
		t := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if !done && !t.end.less(pos) {
			emit(pos, t.end, t.value)
			if t.end == max {
				done = true
			} else {
				pos = t.end.inc()
			}
		}
	}
	for _, n := range nets {
		for len(stack) > 0 && stack[len(stack)-1].end.less(n.start) {
			pop()
		}
		if len(stack) > 0 && pos.less(n.start) {
			emit(pos, n.start.dec(), stack[len(stack)-1].value)
		}
		stack = append(stack, n)
		pos, done = n.start, false
	}
	for len(stack) > 0 {
		pop()
	}
	merged := out[:0]
	for _, r := range out {
		if k := len(merged); k > 0 && merged[k-1].value == r.value && merged[k-1].hi.inc() == r.lo {
			merged[k-1].hi = r.hi
			continue
		}
		merged = append(merged, r)
	}
	return merged
}

// owner is one claim on a network: rank orders the claims on the same block
// (07_geo.md 5.4: deeper region first, then the smaller code path).
type owner struct {
	value uint32
	depth int
	key   string
}

func (a owner) beats(b owner) bool {
	if a.depth != b.depth {
		return a.depth > b.depth
	}
	return a.key < b.key
}

// collect parses the networks of every owner, resolves blocks claimed by
// several owners, and returns the IPv4 and IPv6 blocks.
func collect(kind string, items []struct {
	o    owner
	nets []string
}, warn *[]string) (v4, v6 []geoNet) {
	claims := map[netip.Prefix]owner{}
	for _, it := range items {
		for _, s := range it.nets {
			p, err := netip.ParsePrefix(strings.TrimSpace(s))
			if err != nil {
				a, aerr := netip.ParseAddr(strings.TrimSpace(s))
				if aerr != nil {
					*warn = append(*warn, fmt.Sprintf("%s %s: bad network %q, skipped", kind, it.o.key, s))
					continue
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			p = p.Masked()
			if p.Addr().Is4In6() {
				*warn = append(*warn, fmt.Sprintf("%s %s: IPv4-mapped network %s, skipped (use the IPv4 form)", kind, it.o.key, s))
				continue
			}
			if old, ok := claims[p]; ok && old.value != it.o.value {
				win, lose := old, it.o
				if it.o.beats(old) {
					win, lose = it.o, old
				}
				*warn = append(*warn, fmt.Sprintf("%s: %s claimed by %s and %s, keeping %s", kind, p, win.key, lose.key, win.key))
				claims[p] = win
				continue
			}
			claims[p] = it.o
		}
	}
	for p, o := range claims {
		s, e := prefixRange(p)
		n := geoNet{start: s, end: e, bits: p.Bits(), value: o.value}
		if p.Addr().Is4() {
			v4 = append(v4, n)
		} else {
			v6 = append(v6, n)
		}
	}
	return v4, v6
}

var (
	maxV4 = u128{0, 0xffffffff}
	maxV6 = u128{^uint64(0), ^uint64(0)}
)

func encode4(rs []geoRange) []byte {
	var b bytes.Buffer
	for _, r := range rs {
		binary.Write(&b, binary.LittleEndian, &GeoRange4{Lo: uint32(r.lo.lo), Hi: uint32(r.hi.lo), Value: r.value})
	}
	return b.Bytes()
}

func encode6(rs []geoRange) []byte {
	var b bytes.Buffer
	for _, r := range rs {
		var rec GeoRange6
		binary.BigEndian.PutUint64(rec.Lo[:8], r.lo.hi)
		binary.BigEndian.PutUint64(rec.Lo[8:], r.lo.lo)
		binary.BigEndian.PutUint64(rec.Hi[:8], r.hi.hi)
		binary.BigEndian.PutUint64(rec.Hi[8:], r.hi.lo)
		rec.Value = r.value
		binary.Write(&b, binary.LittleEndian, &rec)
	}
	return b.Bytes()
}

// GeoIndex is the address library flattened into non-overlapping ranges
// (07_geo.md 5). BuildGeo writes it out; the GLSB compiler uses Lookup to
// give members their region and operator (01_glsb_snapshot.md 8), so both
// see the same longest-prefix result.
type GeoIndex struct {
	recs               []GeoRegionRec
	v4r, v6r, v4i, v6i []geoRange
	Warnings           []string
}

// NewGeoIndex resolves nested and conflicting networks. Bad networks and
// blocks claimed twice are reported in Warnings, never fatal (07_geo.md 5.4).
func NewGeoIndex(regions []GeoRegion, isps []GeoISP) *GeoIndex {
	g := &GeoIndex{}

	// REGIONS: index 0 unknown, then one entry per distinct path, sorted.
	rs := append([]GeoRegion(nil), regions...)
	sort.SliceStable(rs, func(i, j int) bool { return rs[i].Path < rs[j].Path })
	index := map[string]uint32{}
	g.recs = []GeoRegionRec{{}}
	var items []struct {
		o    owner
		nets []string
	}
	for i := range rs {
		r := &rs[i]
		if r.depth() == 0 {
			g.Warnings = append(g.Warnings, fmt.Sprintf("region %q has no stable id, skipped", r.Path))
			continue
		}
		idx, ok := index[r.Path]
		if !ok {
			idx = uint32(len(g.recs))
			index[r.Path] = idx
			g.recs = append(g.recs, GeoRegionRec{ID: r.IDs})
		}
		items = append(items, struct {
			o    owner
			nets []string
		}{owner{idx, r.depth(), r.Path}, r.Networks})
	}
	r4, r6 := collect("region", items, &g.Warnings)

	items = items[:0]
	for _, p := range isps {
		if p.ID == 0 {
			g.Warnings = append(g.Warnings, fmt.Sprintf("isp %q has no stable id, skipped", p.Code))
			continue
		}
		items = append(items, struct {
			o    owner
			nets []string
		}{owner{p.ID, 0, p.Code}, p.Networks})
	}
	i4, i6 := collect("isp", items, &g.Warnings)

	g.v4r, g.v6r = flatten(r4, maxV4), flatten(r6, maxV6)
	g.v4i, g.v6i = flatten(i4, maxV4), flatten(i6, maxV6)
	return g
}

func findRange(rs []geoRange, a u128) uint32 {
	i := sort.Search(len(rs), func(i int) bool { return a.less(rs[i].lo) })
	if i == 0 || rs[i-1].hi.less(a) {
		return 0
	}
	return rs[i-1].value
}

// Lookup returns the four region ids and the operator id of an address
// (0 = unknown), the same answer the plugin gets from geo.snap (07_geo.md 6).
func (g *GeoIndex) Lookup(a netip.Addr) (region [4]uint32, isp uint32) {
	if !a.IsValid() {
		return
	}
	a = a.Unmap()
	v := addrU128(a)
	var idx uint32
	if a.Is4() {
		idx, isp = findRange(g.v4r, v), findRange(g.v4i, v)
	} else {
		idx, isp = findRange(g.v6r, v), findRange(g.v6i, v)
	}
	return g.recs[idx].ID, isp
}

// BuildGeo assembles geo.snap. Bad networks and blocks claimed twice are
// reported as warnings, never fatal (07_geo.md 5.4).
func BuildGeo(regions []GeoRegion, isps []GeoISP, digest, version uint64, producer string) ([]byte, []string, error) {
	g := NewGeoIndex(regions, isps)
	data, err := g.Build(digest, version, producer)
	return data, g.Warnings, err
}

// Build writes the index as geo.snap.
func (g *GeoIndex) Build(digest, version uint64, producer string) ([]byte, error) {
	recs, v4r, v6r, v4i, v6i := g.recs, g.v4r, g.v6r, g.v4i, g.v6i
	var regBuf, infoBuf bytes.Buffer
	binary.Write(&regBuf, binary.LittleEndian, recs)
	binary.Write(&infoBuf, binary.LittleEndian, &GeoInfo{
		RegionCount: uint32(len(recs)), V4RegionCount: uint32(len(v4r)), V6RegionCount: uint32(len(v6r)),
		V4ISPCount: uint32(len(v4i)), V6ISPCount: uint32(len(v6i)), SourceDigest: digest,
	})
	b := New(FileGeo, 1, 0, version, producer)
	b.AddScalar(GeoSectionInfo, infoBuf.Bytes())
	b.AddSection(GeoSectionRegions, SectionRequired, SizeGeoRegion, uint32(len(recs)), regBuf.Bytes())
	b.AddSection(GeoSectionV4Region, SectionRequired, SizeGeoRange4, uint32(len(v4r)), encode4(v4r))
	b.AddSection(GeoSectionV6Region, SectionRequired, SizeGeoRange6, uint32(len(v6r)), encode6(v6r))
	b.AddSection(GeoSectionV4ISP, SectionRequired, SizeGeoRange4, uint32(len(v4i)), encode4(v4i))
	b.AddSection(GeoSectionV6ISP, SectionRequired, SizeGeoRange6, uint32(len(v6i)), encode6(v6i))
	return b.Build()
}
