//go:build unix

package format

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
)

// P2-1: the health table sync keeps MS_ASYNC as 02_health_table.md 5 and
// 00_common.md 7.1 prescribe (the table is rebuildable; only visibility is
// promised).
func TestHealthSyncFlag(t *testing.T) {
	if msyncFlags != syscall.MS_ASYNC {
		t.Fatalf("msync flags = %d, want MS_ASYNC (%d)", msyncFlags, syscall.MS_ASYNC)
	}
}

// P2-2: SetMember/SetPool encode every field at the documented offset and
// zero the padding, matching binary.Write of the slot with Seq 0.
func TestHealthWriterSetEncoding(t *testing.T) {
	members := []*HTMemberSlot{nil}
	pools := []*HTPoolSlot{nil}
	data, err := BuildHealthTable(members, pools, 1, 1, "test")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "health.tbl")
	if err := Publish(path, data, 0640); err != nil {
		t.Fatal(err)
	}
	w, err := OpenHealthWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	m := HTMemberSlot{Flags: 1, DomainID: 2, PoolID: 3, TargetKind: 4, Reach: 5, TargetID: 6,
		ValidUntilMs: 7, RTTUs: 8, BizLoad: 9, LinkLoad: 10, LoadValidUntilMs: 11,
		HealthVersion: 12, LoadVersion: 13}
	// Poison the padding bytes first: the encoder must overwrite them with 0.
	w.mem[w.memberOff+14] = 0xff
	w.mem[w.memberOff+15] = 0xff
	if err := w.SetMember(0, &m); err != nil {
		t.Fatal(err)
	}
	got := append([]byte(nil), w.mem[w.memberOff:w.memberOff+SizeHTMemberSlot]...)
	ref := m
	ref.Seq = 0
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.LittleEndian, &ref); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[4:], buf.Bytes()[4:]) {
		t.Fatalf("member bytes:\n got %x\nwant %x", got[4:], buf.Bytes()[4:])
	}

	p := HTPoolSlot{Flags: 11, DomainID: 12, PoolID: 13, Status: 14, Version: 15}
	for i := 0; i < 7; i++ {
		w.mem[w.poolOff+17+uint64(i)] = 0xff
	}
	if err := w.SetPool(0, &p); err != nil {
		t.Fatal(err)
	}
	got = append([]byte(nil), w.mem[w.poolOff:w.poolOff+SizeHTPoolSlot]...)
	refP := p
	refP.Seq = 0
	buf.Reset()
	if err := binary.Write(&buf, binary.LittleEndian, &refP); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[4:], buf.Bytes()[4:]) {
		t.Fatalf("pool bytes:\n got %x\nwant %x", got[4:], buf.Bytes()[4:])
	}
}

// P2-6: concurrent Publish calls to the same path each write through their
// own temp file; no call fails, the result is one complete payload and no
// temp file is left behind.
func TestPublishConcurrentSamePath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.dat")
	const goroutines, iters, size = 8, 20, 4096
	payload := func(g, it int) []byte {
		b := bytes.Repeat([]byte{byte(0x10 + g)}, size)
		binary.LittleEndian.PutUint32(b[0:], uint32(g))
		binary.LittleEndian.PutUint32(b[size-4:], uint32(it))
		return b
	}
	var wg sync.WaitGroup
	errs := make(chan error, goroutines*iters)
	start := make(chan struct{})
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			<-start
			for it := 0; it < iters; it++ {
				if err := Publish(path, payload(g, it), 0640); err != nil {
					errs <- err
					return
				}
			}
		}(g)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Publish: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != size {
		t.Fatalf("published file len %d, want %d", len(got), size)
	}
	g := int(got[40]) - 0x10
	if g < 0 || g >= goroutines || binary.LittleEndian.Uint32(got[0:]) != uint32(g) {
		t.Fatalf("published file is torn: byte40 %#x head %x", got[40], got[:8])
	}
	for i := 4; i < size-4; i++ {
		if got[i] != byte(0x10+g) {
			t.Fatalf("published file is torn at %d: %#x", i, got[i])
		}
	}
	if it := binary.LittleEndian.Uint32(got[size-4:]); it >= iters {
		t.Fatalf("published file tail %d", it)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 {
		t.Fatalf("temp files left behind: %v", ents)
	}
}

// P2-7: a network with an IPv6 zone is rejected, not taken as /128.
func TestGeoRejectsZone(t *testing.T) {
	regions := []GeoRegion{
		{Path: "AS-CN", IDs: [4]uint32{1, 2}, Networks: []string{"fe80::1%eth0", "fe80::1%eth0/64", "2001:db8::/32"}},
	}
	g := NewGeoIndex(regions, nil)
	ws := strings.Join(g.Warnings, "\n")
	if strings.Count(ws, "bad network") != 2 {
		t.Fatalf("warnings:\n%s", ws)
	}
	if reg, _ := g.Lookup(netip.MustParseAddr("fe80::1")); reg != [4]uint32{} {
		t.Fatalf("zoned network accepted: %v", reg)
	}
	if reg, _ := g.Lookup(netip.MustParseAddr("2001:db8::1")); reg[1] != 2 {
		t.Fatalf("2001:db8::1 = %v", reg)
	}
}

// P2-8: the same region path with different ids is reported and the first
// row is kept.
func TestGeoDuplicatePathDiffIDsWarns(t *testing.T) {
	regions := []GeoRegion{
		{Path: "AS-CN", IDs: [4]uint32{1, 2}, Networks: []string{"10.0.0.0/8"}},
		{Path: "AS-CN", IDs: [4]uint32{1, 9}, Networks: []string{"192.0.2.0/24"}},
	}
	g := NewGeoIndex(regions, nil)
	ws := strings.Join(g.Warnings, "\n")
	if !strings.Contains(ws, "AS-CN") || !strings.Contains(ws, "different ids") {
		t.Fatalf("warnings:\n%s", ws)
	}
	if reg, _ := g.Lookup(netip.MustParseAddr("10.0.0.1")); reg != [4]uint32{1, 2, 0, 0} {
		t.Fatalf("10.0.0.1 = %v", reg)
	}
	// Same path with the same ids is not a warning.
	g = NewGeoIndex(append(regions[:1], GeoRegion{Path: "AS-CN", IDs: [4]uint32{1, 2},
		Networks: []string{"192.0.2.0/24"}}), nil)
	if len(g.Warnings) != 0 {
		t.Fatalf("warnings: %v", g.Warnings)
	}
}

// P2-9: EncodeSecIPLists rejects an unknown Kind.
func TestEncodeSecIPListsRejectsKind(t *testing.T) {
	good, err := NewSecIPListAddr(netip.MustParseAddr("10.0.0.1"), IPListBlack, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []uint8{0, 4, 255} {
		e := good
		e.Kind = kind
		if _, err := EncodeSecIPLists([]SecIPList{e}); err == nil {
			t.Errorf("kind %d accepted", kind)
		}
	}
}

// P2-10: slotsFor panics on counts it cannot represent instead of looping
// forever.
func TestSlotsForLimit(t *testing.T) {
	for _, c := range []struct {
		n    int
		want uint32
	}{{0, 1}, {1, 2}, {2, 4}, {3, 8}, {1 << 10, 1 << 11}, {1 << 30, 1 << 31}} {
		if got := slotsFor(c.n); got != c.want {
			t.Errorf("slotsFor(%d) = %d, want %d", c.n, got, c.want)
		}
	}
	defer func() {
		if recover() == nil {
			t.Fatal("slotsFor(1<<30+1) did not panic")
		}
	}()
	slotsFor(1<<30 + 1)
}

// P2-11: the mmap length conversion rejects sizes that do not fit in int.
func TestMmapLen(t *testing.T) {
	if n, err := mmapLen(4096, 1<<20); err != nil || n != 4096 {
		t.Fatalf("mmapLen(4096) = %d, %v", n, err)
	}
	if n, err := mmapLen(1<<20, 1<<20); err != nil || n != 1<<20 {
		t.Fatalf("mmapLen(max) = %d, %v", n, err)
	}
	if _, err := mmapLen(1<<20+1, 1<<20); err == nil {
		t.Fatal("oversize mapping accepted")
	}
	if _, err := mmapLen(-1, 1<<20); err == nil {
		t.Fatal("negative size accepted")
	}
}

// P2-13: hand decoding of STATUS matches binary.Write of STStatus.
func TestStateStatusDecode(t *testing.T) {
	s, err := newStateFile(state60Image(t, [3]uint64{0, 0, 0}, emptyCounters(), 1, nil, 0))
	if err != nil {
		t.Fatal(err)
	}
	want := STStatus{Seq: 2, DomainHashSeed: 0x12345678,
		PluginVersion: [32]byte{1, 2, 3}, StartedAtMs: 100, HeartbeatMs: 101,
		Files:             [6]STFileVer{{LoadedVersion: 7, LastError: 8}, {LoadedVersion: 9}},
		SupportedMajorMin: [6]uint16{1, 2, 3, 4, 5, 6}, SupportedMajorMax: [6]uint16{11, 12, 13, 14, 15, 16},
		Degraded: 2, HealthLastUpdateMs: 200, CmdDoneID: 201, CmdLastResult: 5, InstanceID: 202}
	sec := s.sections[STSectionStatus]
	putLittle(t, s.mem[sec.Off:sec.Off+SizeSTStatus], &want)
	got, err := s.Status()
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("Status = %+v, want %+v", got, want)
	}
}

// P2-13: hand decoding of COUNTERS sums the header and every shard.
func TestStateCountersDecode(t *testing.T) {
	const shards = 2
	img := make([]byte, SizeSTCountersHeader+shards*SizeSTCounterShard)
	h := STCountersHeader{ViewCount: 2, Internal: [32]uint64{9, 8, 7}}
	copy(h.Views[0].Name[:], "view-a")
	copy(h.Views[1].Name[:], "view-b")
	putLittle(t, img, &h)
	shs := [shards]STCounterShard{}
	for k := 0; k < shards; k++ {
		sh := &shs[k]
		sh.TotalQueries = uint64(10 + k)
		sh.Denied = uint64(20 + k)
		sh.ErrResponses = uint64(30 + k)
		sh.NewV4 = uint64(40 + k)
		sh.NewV6 = uint64(50 + k)
		sh.ByQtype[1] = uint64(100 + k)
		sh.ByQtype[255] = uint64(200 + k)
		sh.Views[0] = STViewCounts{Queries: uint64(300 + k), Denied: uint64(400 + k), ErrResponses: uint64(500 + k)}
		sh.Views[1] = STViewCounts{Queries: uint64(600 + k)}
		putLittle(t, img[SizeSTCountersHeader+k*SizeSTCounterShard:], sh)
	}
	s, err := newStateFile(state60Image(t, [3]uint64{0, 0, 0}, img, shards, nil, 0))
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Counters()
	if err != nil {
		t.Fatal(err)
	}
	var want STCounters
	want.ViewCount = h.ViewCount
	want.Internal = h.Internal
	for i := range want.Views {
		copy(want.Views[i].Name[:], h.Views[i].Name[:])
	}
	for k := range shs {
		sh := &shs[k]
		want.TotalQueries += sh.TotalQueries
		want.Denied += sh.Denied
		want.ErrResponses += sh.ErrResponses
		want.NewV4 += sh.NewV4
		want.NewV6 += sh.NewV6
		for i := range sh.ByQtype {
			want.ByQtype[i] += sh.ByQtype[i]
		}
		for i := range sh.Views {
			want.Views[i].Queries += sh.Views[i].Queries
			want.Views[i].Denied += sh.Views[i].Denied
			want.Views[i].ErrResponses += sh.Views[i].ErrResponses
		}
	}
	if got != want {
		t.Fatal("Counters differs from binary.Read result")
	}
}

// P2-14: buildTopoIndex tolerates offsets and counts past the encoded
// slices instead of panicking.
func TestBuildTopoIndexBounds(t *testing.T) {
	// Group claims more rules than exist.
	e := &glsbEnc{conds: []GlsbTopoCondRec{{}}, ids: []uint32{1}, nets: []GlsbNetRec{{}}, member: []GlsbMemberRec{{}}}
	groups := []GlsbTopoGroupRec{{RulesOff: 0, RulesCount: 3}}
	rules := []GlsbTopoRuleRec{{}}
	buildTopoIndex(1, groups, rules, e, nil, nil, nil, nil, 0)

	// Rule and condition offsets and value counts past the slices.
	e = &glsbEnc{
		conds:  []GlsbTopoCondRec{{Kind: GlsbCondNet, ValsOff: 9, ValsCount: 4}, {Kind: GlsbCondRegion, ValsOff: 7, ValsCount: 2}},
		ids:    []uint32{1},
		nets:   []GlsbNetRec{{Family: 4, PrefixLen: 24}},
		member: []GlsbMemberRec{{Kind: GlsbMemberService, Target: 9}},
	}
	groups = []GlsbTopoGroupRec{{RulesOff: 0, RulesCount: 1}}
	rules = []GlsbTopoRuleRec{{SrcOff: 5, SrcCount: 2, DstOff: 6, DstCount: 2}}
	buildTopoIndex(1, groups, rules, e, nil, nil, nil, nil, 0)

	// Condition values past IDS and NETS.
	for _, c := range []GlsbTopoCondRec{
		{Kind: GlsbCondNet, ValsOff: 9, ValsCount: 4},
		{Kind: GlsbCondRegion, ValsOff: 9, ValsCount: 4},
	} {
		e2 := &glsbEnc{conds: []GlsbTopoCondRec{c}, ids: []uint32{1}, nets: []GlsbNetRec{{}}, member: []GlsbMemberRec{{}}}
		r2 := []GlsbTopoRuleRec{{SrcOff: 0, SrcCount: 1, DstOff: 0, DstCount: 1}}
		buildTopoIndex(1, []GlsbTopoGroupRec{{RulesOff: 0, RulesCount: 1}}, r2, e2, nil, nil, nil, nil, 0)
	}

	// Destination bitmaps: member list and service/record targets past range.
	groups = []GlsbTopoGroupRec{{RulesOff: 0, RulesCount: 1}}
	rules = []GlsbTopoRuleRec{{DstOff: 0, DstCount: 0}}
	pools := []GlsbPoolRec{{Alg: GlsbAlgsetRec{TopoGroup: 0}, MembersOff: 8, MembersCount: 2}}
	doms := []GlsbDomainRec{{Alg: GlsbAlgsetRec{TopoGroup: 0}, MembersOff: 0, MembersCount: 2}}
	buildTopoIndex(1, groups, rules, e, doms, pools, nil, nil, 0)

	// A member target past SVCS and RECS.
	for _, kind := range []uint8{GlsbMemberService, 2} {
		e = &glsbEnc{conds: []GlsbTopoCondRec{{}}, member: []GlsbMemberRec{{Kind: kind, Target: 9}}}
		doms = []GlsbDomainRec{{Alg: GlsbAlgsetRec{TopoGroup: 0}, MembersOff: 0, MembersCount: 1}}
		buildTopoIndex(1, groups, rules, e, doms, nil, nil, nil, 0)
	}
}
