package format

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
)

func refEncode4(rs []geoRange) []byte {
	var b bytes.Buffer
	for _, r := range rs {
		binary.Write(&b, binary.LittleEndian, &GeoRange4{Lo: uint32(r.lo.lo), Hi: uint32(r.hi.lo), Value: r.value})
	}
	return b.Bytes()
}

func refEncode6(rs []geoRange) []byte {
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

func TestGeoEncodeLayout(t *testing.T) {
	r4 := []geoRange{
		{u128{0, 0x01020304}, u128{0, 0x010203ff}, 7},
		{u128{0, 0x0a000000}, u128{0, 0x0a0000ff}, 9},
	}
	if got, want := encode4(r4), refEncode4(r4); !bytes.Equal(got, want) {
		t.Fatalf("encode4 = %x, want %x", got, want)
	}
	r6 := []geoRange{
		{u128{0x20010db800000000, 1}, u128{0x20010db800000000, 0xffffffffffffffff}, 3},
		{u128{^uint64(0), ^uint64(0) - 1}, u128{^uint64(0), ^uint64(0)}, 4},
	}
	if got, want := encode6(r6), refEncode6(r6); !bytes.Equal(got, want) {
		t.Fatalf("encode6 differs:\n got %x\nwant %x", got, want)
	}
}

// P1-2: the geo range encoders write into one preallocated slice.
func TestGeoEncodeAllocs(t *testing.T) {
	r4 := make([]geoRange, 1000)
	for i := range r4 {
		r4[i] = geoRange{u128{0, uint64(i) << 8}, u128{0, uint64(i)<<8 | 0xff}, uint32(i)}
	}
	if a := testing.AllocsPerRun(5, func() { _ = encode4(r4) }); a > 1 {
		t.Fatalf("encode4 allocs = %v, want <= 1", a)
	}
	r6 := make([]geoRange, 1000)
	for i := range r6 {
		r6[i] = geoRange{u128{1, uint64(i) << 8}, u128{1, uint64(i)<<8 | 0xff}, uint32(i)}
	}
	if a := testing.AllocsPerRun(5, func() { _ = encode6(r6) }); a > 1 {
		t.Fatalf("encode6 allocs = %v, want <= 1", a)
	}
}

func TestGeoCollectConflicts(t *testing.T) {
	regions := []GeoRegion{
		{Path: "AS-CN", IDs: [4]uint32{1, 2}, Networks: []string{
			"10.0.0.0/8", "10.1.0.0/16", "10.1.0.0/16", "203.0.113.7", "192.0.2.0/24",
		}},
		{Path: "AS-CN-SC", IDs: [4]uint32{1, 2, 3}, Networks: []string{"10.1.0.0/16", "bad", "::ffff:10.9.0.0/104"}},
	}
	g := NewGeoIndex(regions, nil)
	// 10.1/16 is deeper, so AS-CN-SC wins inside AS-CN's 10/8.
	if reg, _ := g.Lookup(netip.MustParseAddr("10.1.2.3")); reg[2] != 3 {
		t.Fatalf("10.1.2.3 = %v", reg)
	}
	if reg, _ := g.Lookup(netip.MustParseAddr("10.2.0.1")); reg[1] != 2 || reg[2] != 0 {
		t.Fatalf("10.2.0.1 = %v", reg)
	}
	// A bare address is a full-length prefix.
	if reg, _ := g.Lookup(netip.MustParseAddr("203.0.113.7")); reg[1] != 2 {
		t.Fatalf("203.0.113.7 = %v", reg)
	}
	if reg, _ := g.Lookup(netip.MustParseAddr("203.0.113.8")); reg != [4]uint32{} {
		t.Fatalf("203.0.113.8 = %v", reg)
	}
	var w strings.Builder
	for _, s := range g.Warnings {
		w.WriteString(s)
		w.WriteByte('\n')
	}
	ws := w.String()
	for _, want := range []string{"bad network \"bad\"", "IPv4-mapped", "claimed by AS-CN-SC and AS-CN, keeping AS-CN-SC"} {
		if !strings.Contains(ws, want) {
			t.Fatalf("warnings missing %q:\n%s", want, ws)
		}
	}
	// The same network listed twice by one owner is not a warning.
	if strings.Count(ws, "claimed by") != 1 {
		t.Fatalf("warnings:\n%s", ws)
	}
}

func TestGeoBuildLayout(t *testing.T) {
	regions := []GeoRegion{
		{Path: "AS-CN", IDs: [4]uint32{1, 2}, Networks: []string{"10.0.0.0/8"}},
		{Path: "AS-CN-SC", IDs: [4]uint32{1, 2, 3}, Networks: []string{"10.1.0.0/16"}},
		{Path: "AS-US", IDs: [4]uint32{4, 5}, Networks: []string{"2001:db8::/32"}},
	}
	isps := []GeoISP{{Code: "ISP1", ID: 7, Networks: []string{"10.0.0.0/8"}}}
	data, warn, err := BuildGeo(regions, isps, 99, 5, "geo-test")
	if err != nil {
		t.Fatal(err)
	}
	if len(warn) != 0 {
		t.Fatalf("warnings %v", warn)
	}
	f, err := Parse(data, func(m uint16) bool { return m == 1 })
	if err != nil {
		t.Fatal(err)
	}
	if f.Header.FileType != FileGeo {
		t.Fatalf("type %v", f.Header.FileType)
	}
	g := NewGeoIndex(regions, isps)
	for id, want := range map[uint32][]byte{
		GeoSectionV4Region: refEncode4(g.v4r),
		GeoSectionV6Region: refEncode6(g.v6r),
		GeoSectionV4ISP:    refEncode4(g.v4i),
		GeoSectionV6ISP:    refEncode6(g.v6i),
	} {
		got, _, err := f.ReadSection(id)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("section %d differs:\n got %x\nwant %x", id, got, want)
		}
	}
	info, _, _ := f.ReadSection(GeoSectionInfo)
	gi := GeoInfo{
		RegionCount: 4, V4RegionCount: uint32(len(g.v4r)), V6RegionCount: uint32(len(g.v6r)),
		V4ISPCount: uint32(len(g.v4i)), V6ISPCount: uint32(len(g.v6i)), SourceDigest: 99,
	}
	var ib bytes.Buffer
	binary.Write(&ib, binary.LittleEndian, &gi)
	if !bytes.Equal(info, ib.Bytes()) {
		t.Fatalf("INFO %x, want %x", info, ib.Bytes())
	}
}

// PG geo arrays may hold several networks in one comma-separated element
// (e.g. "1.34.0.2/31,1.34.0.4/32"); each segment is parsed on its own.
func TestGeoCollectCommaSeparated(t *testing.T) {
	regions := []GeoRegion{
		{Path: "AS-TW", IDs: [4]uint32{1, 2, 3}, Networks: []string{
			"1.34.0.2/31,1.34.0.4/32",
			"2001:db8::/32,2001:db9::1",
		}},
		{Path: "AS-CN", IDs: [4]uint32{1, 2, 4}, Networks: []string{
			"10.0.0.0/8, bogus, 10.2.0.0/16, ::ffff:10.9.0.0/104",
			"192.0.2.0/24, 192.0.3.0/24,",
			", ,",
		}},
	}
	g := NewGeoIndex(regions, nil)
	for _, a := range []string{"1.34.0.2", "1.34.0.3", "1.34.0.4", "2001:db8::1", "2001:db9::1"} {
		if reg, _ := g.Lookup(netip.MustParseAddr(a)); reg[2] != 3 {
			t.Fatalf("%s = %v, want AS-TW", a, reg)
		}
	}
	if reg, _ := g.Lookup(netip.MustParseAddr("1.34.0.5")); reg != [4]uint32{} {
		t.Fatalf("1.34.0.5 = %v", reg)
	}
	for _, a := range []string{"10.1.1.1", "10.2.3.4", "192.0.2.5", "192.0.3.5"} {
		if reg, _ := g.Lookup(netip.MustParseAddr(a)); reg[2] != 4 {
			t.Fatalf("%s = %v, want AS-CN", a, reg)
		}
	}
	ws := strings.Join(g.Warnings, "\n")
	if got := strings.Count(ws, "bad network"); got != 1 || !strings.Contains(ws, `bad network "bogus"`) {
		t.Fatalf("bad network warnings = %d:\n%s", got, ws)
	}
	if got := strings.Count(ws, "IPv4-mapped"); got != 1 || !strings.Contains(ws, "::ffff:10.9.0.0/104") {
		t.Fatalf("IPv4-mapped warnings = %d:\n%s", got, ws)
	}
	if len(g.Warnings) != 2 {
		t.Fatalf("warnings = %v", g.Warnings)
	}
}

// A comma-separated element must produce the same file as the equivalent
// separate elements.
func TestGeoBuildCommaSeparatedSameOutput(t *testing.T) {
	split := []GeoRegion{
		{Path: "AS-CN", IDs: [4]uint32{1, 2}, Networks: []string{"10.0.0.0/8, 10.1.0.0/16"}},
		{Path: "AS-US", IDs: [4]uint32{4, 5}, Networks: []string{"2001:db8::/32,2001:db9::/32"}},
	}
	sep := []GeoRegion{
		{Path: "AS-CN", IDs: [4]uint32{1, 2}, Networks: []string{"10.0.0.0/8", "10.1.0.0/16"}},
		{Path: "AS-US", IDs: [4]uint32{4, 5}, Networks: []string{"2001:db8::/32", "2001:db9::/32"}},
	}
	isps := []GeoISP{{Code: "ISP1", ID: 7, Networks: []string{"10.0.0.0/8,10.0.0.0/8"}}}
	ispsSep := []GeoISP{{Code: "ISP1", ID: 7, Networks: []string{"10.0.0.0/8"}}}
	d1, w1, err := BuildGeo(split, isps, 99, 5, "geo-test")
	if err != nil {
		t.Fatal(err)
	}
	d2, w2, err := BuildGeo(sep, ispsSep, 99, 5, "geo-test")
	if err != nil {
		t.Fatal(err)
	}
	if len(w1) != 0 || len(w2) != 0 {
		t.Fatalf("warnings %v / %v", w1, w2)
	}
	if !bytes.Equal(d1, d2) {
		t.Fatalf("BuildGeo differs for comma-separated vs separate networks")
	}
}

// P1-1: two rows of one ISP id claim the same network (codes "A" and "Z");
// the second row must not replace the first as the owner, so the best code
// "A" still beats the other operator "M".
func TestGeoResolveClaimsSameValueKeepsBestOwner(t *testing.T) {
	isps := []GeoISP{
		{ID: 1, Code: "A", Networks: []string{"10.0.0.0/8"}},
		{ID: 1, Code: "Z", Networks: []string{"10.0.0.0/8"}},
		{ID: 2, Code: "M", Networks: []string{"10.0.0.0/8"}},
	}
	g := NewGeoIndex(nil, isps)
	if _, isp := g.Lookup(netip.MustParseAddr("10.1.2.3")); isp != 1 {
		t.Fatalf("isp = %d, want 1 (the row with code A)", isp)
	}
	if len(g.Warnings) != 1 || !strings.Contains(g.Warnings[0], "keeping A") {
		t.Fatalf("warnings: %v", g.Warnings)
	}
}
