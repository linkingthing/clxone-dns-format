//go:build unix

package format

import (
	"encoding/binary"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// namesSnapshot is a small valid snapshot with every kind of name.
func namesSnapshot() *GlsbSnapshot {
	none := GlsbAlgSet{Primary: 2, TopoGroup: NoRow}
	s := &GlsbSnapshot{
		Global: GlsbGlobal{SmartEnable: true},
		Services: []GlsbService{
			{StableID: 5, Name: "web-1", Addr: netip.MustParseAddr("192.0.2.1")},
			{StableID: 11, Name: "web-2", Addr: netip.MustParseAddr("2001:db8::2")},
		},
		Records: []GlsbRecord{{StableID: 6, RRType: 1, Rdata: []byte{198, 51, 100, 7},
			Addr: netip.MustParseAddr("198.51.100.7"), Text: "198.51.100.7"}},
		Pools: []GlsbPool{{StableID: 1, Name: "pool-a", RRType: 1, Alg: none,
			Members: []GlsbMember{{Kind: GlsbMemberService, Target: 0, Weight: 1}}}},
		Domains: []GlsbDomain{
			{StableID: 7, Name: "a.example.com", RRType: 1, Mode: GlsbModeService, ReturnCount: 1, Alg: none,
				PoolTopoGroup: NoRow, FallbackPool: NoRow,
				Members: []GlsbMember{{Kind: GlsbMemberService, Target: 0, Weight: 1}, {Kind: GlsbMemberRecord, Target: 0, Weight: 1}}},
			{StableID: 9, Name: "b.example.com", RRType: 1, Mode: GlsbModePool, ReturnCount: 1, Alg: none,
				PoolTopoGroup: NoRow, FallbackPool: NoRow, PoolAlg: 2,
				Pools: []GlsbDomainPool{{Pool: 0, Weight: 1, Slots: []uint32{GlsbNone}, PoolSlot: GlsbNone}}},
		},
	}
	GlsbNumberNames(s)
	return s
}

func TestParseGlsbNames(t *testing.T) {
	data, warn, err := BuildGlsb(namesSnapshot(), 42, "test", 0)
	if err != nil || len(warn) != 0 {
		t.Fatal(err, warn)
	}
	n, err := ParseGlsbNames(data)
	if err != nil {
		t.Fatal(err)
	}
	want := &GlsbNames{Version: 42,
		Domains:  map[uint32]string{7: "a.example.com", 9: "b.example.com"},
		Pools:    map[uint32]string{1: "pool-a"},
		Services: map[uint32]string{5: "web-1", 11: "web-2"},
		Records:  map[uint32]string{6: "198.51.100.7"}}
	if !reflect.DeepEqual(n, want) {
		t.Errorf("got %+v\nwant %+v", n, want)
	}
	// A damaged file is refused (body CRC), so is another file type.
	bad := append([]byte(nil), data...)
	bad[len(bad)-1] ^= 1
	if _, err := ParseGlsbNames(bad); err == nil {
		t.Error("damaged glsb.snap accepted")
	}
	img, err := New(FileHealthTable, 1, 0, 1, "x").AddScalar(1, make([]byte, 8)).Build()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseGlsbNames(img); err == nil {
		t.Error("health.tbl accepted as glsb.snap")
	}
}

// A time strategy with an offset outside its period (or offsets with the
// strategy off) keeps the domain out of the snapshot with a warning; the
// last second of each period is accepted (01_glsb_snapshot.md 5.2).
func TestGlsbTimeStrategyRange(t *testing.T) {
	for _, c := range []struct {
		mode       uint8
		start, end uint32
		ok         bool
	}{
		{GlsbTsOff, 0, 0, true}, {GlsbTsOff, 0, 1, false}, {GlsbTsOff, 1, 0, false},
		{GlsbTsDaily, 86399, 0, true}, {GlsbTsDaily, 86400, 0, false}, {GlsbTsDaily, 0, 86400, false},
		{GlsbTsWeekly, 7*86400 - 1, 0, true}, {GlsbTsWeekly, 7 * 86400, 0, false}, {GlsbTsWeekly, 0, 7 * 86400, false},
		{GlsbTsMonthly, 31*86400 - 1, 0, true}, {GlsbTsMonthly, 31 * 86400, 0, false}, {GlsbTsMonthly, 0, 31 * 86400, false},
		{7, 1 << 30, 1 << 30, true}, // unknown mode: read as no strategy
	} {
		s := namesSnapshot()
		s.Domains[0].TsMode, s.Domains[0].TsStart, s.Domains[0].TsEnd = c.mode, c.start, c.end
		data, warn, err := BuildGlsb(s, 42, "test", 0)
		if err != nil {
			t.Fatal(err)
		}
		n, err := ParseGlsbNames(data)
		if err != nil {
			t.Fatal(err)
		}
		_, in := n.Domains[7]
		if in != c.ok || (len(warn) == 0) != c.ok {
			t.Errorf("mode %d %d-%d: in snapshot %v (warnings %v), want %v", c.mode, c.start, c.end, in, warn, c.ok)
		}
	}
}

// P2-4: a bad view with a name is skipped before the duplicate check, so a
// valid view with the same name is kept; a second valid one is still left out.
func TestBuildGlsbViewsBadSkippedBeforeDuplicate(t *testing.T) {
	s := namesSnapshot()
	s.Views = []GlsbView{
		{Name: "v1", Alg: 99, ReturnCount: 1},
		{Name: "v1", Alg: GlsbViewAlgRR, ReturnCount: 2},
		{Name: "v2", Alg: GlsbViewAlgRR, ReturnCount: 1},
		{Name: "v2", Alg: GlsbViewAlgStatic, ReturnCount: 3},
	}
	data, warn, err := BuildGlsb(s, 42, "test", 0)
	if err != nil {
		t.Fatal(err)
	}
	ws := strings.Join(warn, "\n")
	if !strings.Contains(ws, `view "v1": algorithm 99 unknown`) {
		t.Fatalf("warnings:\n%s", ws)
	}
	if strings.Contains(ws, `view "v1": twice`) {
		t.Fatalf("valid v1 treated as duplicate:\n%s", ws)
	}
	if !strings.Contains(ws, `view "v2": twice`) {
		t.Fatalf("second valid v2 not reported:\n%s", ws)
	}
	f, err := Parse(data, func(m uint16) bool { return m == GlsbFormatMajor })
	if err != nil {
		t.Fatal(err)
	}
	views, sec, err := f.ReadSection(GlsbSectionViews)
	if err != nil {
		t.Fatal(err)
	}
	if sec.Count != 2 {
		t.Fatalf("views count = %d, want 2", sec.Count)
	}
	strs, _, _ := f.ReadSection(GlsbSectionStrings)
	name := func(rec []byte) string {
		off := binary.LittleEndian.Uint32(rec)
		n := binary.LittleEndian.Uint32(rec[4:])
		return string(strs[off : off+n])
	}
	if name(views[:SizeGlsbView]) != "v1" || views[10] != 2 {
		t.Fatalf("first view %q count %d, want v1/2", name(views[:SizeGlsbView]), views[10])
	}
	second := views[SizeGlsbView : 2*SizeGlsbView]
	if name(second) != "v2" || binary.LittleEndian.Uint16(second[8:]) != GlsbViewAlgRR {
		t.Fatalf("second view %q alg %d, want v2/RR", name(second), binary.LittleEndian.Uint16(second[8:]))
	}
}
