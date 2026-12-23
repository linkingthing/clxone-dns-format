package format

import (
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

// maskEnd returns the last address of the prefix that starts at start with
// the given length in a width-bit address space.
func maskEnd(start u128, bits, width int) u128 {
	host := width - bits
	end := start
	switch {
	case host == 0:
	case host >= 64:
		end.lo = ^uint64(0)
		if host == 128 {
			end.hi = ^uint64(0)
		} else {
			end.hi |= (uint64(1) << (host - 64)) - 1
		}
	default:
		end.lo |= (uint64(1) << host) - 1
	}
	return end
}

type geoNet struct {
	start, end u128
	value      uint32
	bits       uint8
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
	out := make([]geoRange, 0, len(nets))
	stack := make([]geoNet, 0, 16)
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

type geoItem struct {
	o    owner
	nets []string
}

// geoClaim is one parsed network before conflicts are resolved; key is the
// masked network address (uint32 for IPv4, u128 for IPv6), item the index of
// its owner in the items slice.
type geoClaim[T comparable] struct {
	key  T
	bits uint8
	item uint32
}

// resolveClaims sorts the claims of one address family, resolves the blocks
// claimed by several owners (07_geo.md 5.4), and returns one block per
// distinct network.
func resolveClaims[T comparable](kind string, claims []geoClaim[T], items []geoItem,
	lessKey func(a, b T) bool, fmtKey func(key T, bits uint8) string,
	mkNet func(key T, bits uint8, value uint32) geoNet, warn *[]string) []geoNet {
	sort.SliceStable(claims, func(i, j int) bool {
		if claims[i].key != claims[j].key {
			return lessKey(claims[i].key, claims[j].key)
		}
		return claims[i].bits < claims[j].bits
	})
	nets := make([]geoNet, 0, len(claims))
	for i := 0; i < len(claims); {
		j := i + 1
		for j < len(claims) && claims[j].key == claims[i].key && claims[j].bits == claims[i].bits {
			j++
		}
		cur := items[claims[i].item].o
		for k := i + 1; k < j; k++ {
			next := items[claims[k].item].o
			if next.value != cur.value {
				win, lose := cur, next
				if next.beats(cur) {
					win, lose = next, cur
				}
				*warn = append(*warn, fmt.Sprintf("%s: %s claimed by %s and %s, keeping %s", kind,
					fmtKey(claims[i].key, claims[i].bits), win.key, lose.key, win.key))
				cur = win
				continue
			}
			if next.beats(cur) {
				cur = next
			}
		}
		nets = append(nets, mkNet(claims[i].key, claims[i].bits, cur.value))
		i = j
	}
	return nets
}

// collect parses the networks of every owner, resolves blocks claimed by
// several owners, and returns the IPv4 and IPv6 blocks.
func collect(kind string, items []geoItem, warn *[]string) (v4, v6 []geoNet) {
	var c4 []geoClaim[uint32]
	var c6 []geoClaim[u128]
	for it := range items {
		o := items[it].o
		for _, raw := range items[it].nets {
			// PG geo arrays sometimes hold several networks in one element
			// (e.g. "1.34.0.2/31,1.34.0.4/32"): split on commas, trim each
			// segment and skip empty ones. Warnings name the offending
			// trimmed segment (identical to raw when there is no comma).
			for seg := range strings.SplitSeq(raw, ",") {
				str := strings.TrimSpace(seg)
				if str == "" {
					continue
				}
				p, err := netip.ParsePrefix(str)
				if err != nil {
					a, aerr := netip.ParseAddr(str)
					if aerr != nil || a.Zone() != "" {
						*warn = append(*warn, fmt.Sprintf("%s %s: bad network %q, skipped", kind, o.key, str))
						continue
					}
					p = netip.PrefixFrom(a, a.BitLen())
				}
				p = p.Masked()
				if p.Addr().Is4In6() {
					*warn = append(*warn, fmt.Sprintf("%s %s: IPv4-mapped network %s, skipped (use the IPv4 form)", kind, o.key, str))
					continue
				}
				if p.Addr().Is4() {
					b := p.Addr().As4()
					c4 = append(c4, geoClaim[uint32]{binary.BigEndian.Uint32(b[:]), uint8(p.Bits()), uint32(it)})
				} else {
					b := p.Addr().As16()
					c6 = append(c6, geoClaim[u128]{u128{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])},
						uint8(p.Bits()), uint32(it)})
				}
			}
		}
	}
	v4 = resolveClaims(kind, c4, items, func(a, b uint32) bool { return a < b },
		func(key uint32, bits uint8) string {
			return netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(key >> 24), byte(key >> 16), byte(key >> 8), byte(key)}),
				int(bits)).String()
		},
		func(key uint32, bits uint8, value uint32) geoNet {
			start := u128{0, uint64(key)}
			return geoNet{start: start, end: maskEnd(start, int(bits), 32), value: value, bits: bits}
		}, warn)
	v6 = resolveClaims(kind, c6, items, func(a, b u128) bool {
		if a.hi != b.hi {
			return a.hi < b.hi
		}
		return a.lo < b.lo
	}, func(key u128, bits uint8) string {
		return netip.PrefixFrom(netip.AddrFrom16([16]byte{
			byte(key.hi >> 56), byte(key.hi >> 48), byte(key.hi >> 40), byte(key.hi >> 32),
			byte(key.hi >> 24), byte(key.hi >> 16), byte(key.hi >> 8), byte(key.hi),
			byte(key.lo >> 56), byte(key.lo >> 48), byte(key.lo >> 40), byte(key.lo >> 32),
			byte(key.lo >> 24), byte(key.lo >> 16), byte(key.lo >> 8), byte(key.lo),
		}), int(bits)).String()
	}, func(key u128, bits uint8, value uint32) geoNet {
		return geoNet{start: key, end: maskEnd(key, int(bits), 128), value: value, bits: bits}
	}, warn)
	return v4, v6
}

var (
	maxV4 = u128{0, 0xffffffff}
	maxV6 = u128{^uint64(0), ^uint64(0)}
)

func encode4Into(out []byte, rs []geoRange) {
	le := binary.LittleEndian
	for i, r := range rs {
		b := out[i*SizeGeoRange4:]
		le.PutUint32(b, uint32(r.lo.lo))
		le.PutUint32(b[4:], uint32(r.hi.lo))
		le.PutUint32(b[8:], r.value)
		le.PutUint32(b[12:], 0)
	}
}

func encode4(rs []geoRange) []byte {
	out := make([]byte, len(rs)*SizeGeoRange4)
	encode4Into(out, rs)
	return out
}

func encode6Into(out []byte, rs []geoRange) {
	be, le := binary.BigEndian, binary.LittleEndian
	for i, r := range rs {
		b := out[i*SizeGeoRange6:]
		be.PutUint64(b, r.lo.hi)
		be.PutUint64(b[8:], r.lo.lo)
		be.PutUint64(b[16:], r.hi.hi)
		be.PutUint64(b[24:], r.hi.lo)
		le.PutUint32(b[32:], r.value)
		le.PutUint32(b[36:], 0)
	}
}

func encode6(rs []geoRange) []byte {
	out := make([]byte, len(rs)*SizeGeoRange6)
	encode6Into(out, rs)
	return out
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
	var items []geoItem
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
		} else if g.recs[idx].ID != r.IDs {
			g.Warnings = append(g.Warnings, fmt.Sprintf("region %q: repeated with different ids %v and %v, keeping the first",
				r.Path, g.recs[idx].ID, r.IDs))
		}
		items = append(items, geoItem{owner{idx, r.depth(), r.Path}, r.Networks})
	}
	r4, r6 := collect("region", items, &g.Warnings)

	items = items[:0]
	for _, p := range isps {
		if p.ID == 0 {
			g.Warnings = append(g.Warnings, fmt.Sprintf("isp %q has no stable id, skipped", p.Code))
			continue
		}
		items = append(items, geoItem{owner{p.ID, 0, p.Code}, p.Networks})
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

// Build writes the index as geo.snap. Sections are encoded straight into
// the file buffer (Builder fill), so the large range tables are not copied.
func (g *GeoIndex) Build(digest, version uint64, producer string) ([]byte, error) {
	recs, v4r, v6r, v4i, v6i := g.recs, g.v4r, g.v6r, g.v4i, g.v6i
	infoBuf := make([]byte, SizeGeoInfo)
	le := binary.LittleEndian
	le.PutUint32(infoBuf[0:], uint32(len(recs)))
	le.PutUint32(infoBuf[4:], uint32(len(v4r)))
	le.PutUint32(infoBuf[8:], uint32(len(v6r)))
	le.PutUint32(infoBuf[12:], uint32(len(v4i)))
	le.PutUint32(infoBuf[16:], uint32(len(v6i)))
	le.PutUint64(infoBuf[24:], digest)
	b := New(FileGeo, 1, 0, version, producer)
	b.AddScalar(GeoSectionInfo, infoBuf)
	b.AddSectionFill(GeoSectionRegions, SectionRequired, SizeGeoRegion, uint32(len(recs)), len(recs)*SizeGeoRegion,
		func(d []byte) error {
			for i, r := range recs {
				o := i * SizeGeoRegion
				for k := range r.ID {
					le.PutUint32(d[o+4*k:], r.ID[k])
				}
			}
			return nil
		})
	b.AddSectionFill(GeoSectionV4Region, SectionRequired, SizeGeoRange4, uint32(len(v4r)), len(v4r)*SizeGeoRange4,
		func(d []byte) error { encode4Into(d, v4r); return nil })
	b.AddSectionFill(GeoSectionV6Region, SectionRequired, SizeGeoRange6, uint32(len(v6r)), len(v6r)*SizeGeoRange6,
		func(d []byte) error { encode6Into(d, v6r); return nil })
	b.AddSectionFill(GeoSectionV4ISP, SectionRequired, SizeGeoRange4, uint32(len(v4i)), len(v4i)*SizeGeoRange4,
		func(d []byte) error { encode4Into(d, v4i); return nil })
	b.AddSectionFill(GeoSectionV6ISP, SectionRequired, SizeGeoRange6, uint32(len(v6i)), len(v6i)*SizeGeoRange6,
		func(d []byte) error { encode6Into(d, v6i); return nil })
	return b.Build()
}
