//go:build unix

package format

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
)

// grayDayState builds a state.dat 7.0 image with a GRAY_DAY section of the
// given stride and count (04 7.6).
func grayDayState(t *testing.T, stride, count uint32, rows []byte) []byte {
	t.Helper()
	status := make([]byte, SizeSTStatus)
	ring := func(stride, n uint32) []byte {
		return make([]byte, STRingHeaderSize+int(stride*n))
	}
	b := New(FileState, StateFormatMajor, StateFormatMinor, 1, "grayday-test").
		AddScalar(STSectionStatus, status).
		AddSection(STSectionOnline, SectionRequired, SizeSTOnline, 4, make([]byte, SizeSTOnline*4)).
		AddSection(STSectionDomains, SectionRequired, SizeSTDomain, 4, make([]byte, SizeSTDomain*4)).
		AddSection(STSectionCache, SectionRequired, SizeSTCache, 4, make([]byte, SizeSTCache*4)).
		AddSection(STSectionGlsbStats, SectionRequired, SizeSTGlsbStat, 4, make([]byte, SizeSTGlsbStat*4)).
		AddSection(STSectionCounters, SectionRequired, SizeSTCounterShard, 1, make([]byte, SizeSTCounters)).
		AddSection(STSectionCmdRing, SectionRequired, SizeSTCmd, 4, ring(SizeSTCmd, 4)).
		AddSection(STSectionEventRing, SectionRequired, SizeSTEvent, 4, ring(SizeSTEvent, 4)).
		AddSection(STSectionTunnelClients, SectionRequired, SizeSTTunClient, 4, make([]byte, SizeSTTunClient*4)).
		AddSection(STSectionTunnelZones, SectionRequired, SizeSTTunZone, 4, make([]byte, SizeSTTunZone*4)).
		AddSection(STSectionSecEventRing, SectionRequired, SizeSTEvent, 4, ring(SizeSTEvent, 4)).
		AddSection(STSectionSchedEventRing, SectionRequired, SizeSTEvent, 4, ring(SizeSTEvent, 4))
	if stride != 0 {
		b = b.AddSection(STSectionGrayDay, SectionRequired, stride, count, rows)
	}
	img, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	return img
}

// A GRAY_DAY row (state.dat 7.0, 04 7.6): 48 bytes, key family/address/
// prefix_len, day and 64-bit queries; EachGrayDay skips tombstones.
func TestGrayDay(t *testing.T) {
	rows := make([]byte, 4*SizeSTGrayDay)
	le := binary.LittleEndian
	// slot 0: in use, IPv4-mapped 10.0.0.1/32, day 20261224, 7 queries
	o := rows[0*SizeSTGrayDay:]
	le.PutUint32(o[0:], 2)
	le.PutUint32(o[4:], STFlagInUse)
	o[8], o[9], o[10], o[11] = 0, 0, 0, 0
	o[12], o[13], o[14], o[15], o[16], o[17], o[18], o[19] = 0, 0, 0, 0, 0, 0, 0xff, 0xff
	o[20], o[21], o[22], o[23] = 10, 0, 0, 1
	o[24], o[25] = 4, 32
	le.PutUint32(o[28:], 20261224)
	le.PutUint64(o[32:], 7)
	le.PutUint64(o[40:], 1700000000000)
	// slot 1: tombstone, must be skipped
	o = rows[1*SizeSTGrayDay:]
	le.PutUint32(o[4:], STFlagTombstone)
	img := grayDayState(t, SizeSTGrayDay, 4, rows)
	s, err := newStateFile(img)
	if err != nil {
		t.Fatal(err)
	}
	if s.Header.FormatMajor != 7 || s.Header.FormatMinor != 0 {
		t.Fatalf("version %d.%d, want 7.0", s.Header.FormatMajor, s.Header.FormatMinor)
	}
	if SizeSTGrayDay != 48 || STGrayDaySlots != 65536 {
		t.Fatalf("SizeSTGrayDay = %d, slots = %d", SizeSTGrayDay, STGrayDaySlots)
	}
	g, err := s.GrayDay(0)
	if err != nil {
		t.Fatal(err)
	}
	if g.Flags != STFlagInUse || g.Family != 4 || g.PrefixLen != 32 || g.Day != 20261224 || g.Queries != 7 ||
		g.LastSeenMs != 1700000000000 || g.Addr[15] != 1 || g.Addr[12] != 10 || g.Addr[10] != 0xff {
		t.Fatalf("GrayDay(0) = %+v", g)
	}
	n := 0
	if skipped := s.EachGrayDay(func(slot uint32, g *STGrayDay) {
		n++
		if slot != 0 || *g != g0Value() {
			t.Fatalf("EachGrayDay slot %d %+v", slot, *g)
		}
	}); skipped != 0 || n != 1 {
		t.Fatalf("EachGrayDay n=%d skipped=%d", n, skipped)
	}
	if _, err := s.GrayDay(4); err == nil {
		t.Fatal("out-of-range GrayDay accepted")
	}
}

func g0Value() STGrayDay {
	var g STGrayDay
	g.Seq = 2
	g.Flags = STFlagInUse
	g.Addr[10], g.Addr[11] = 0xff, 0xff
	g.Addr[12], g.Addr[15] = 10, 1
	g.Family, g.PrefixLen = 4, 32
	g.Day, g.Queries, g.LastSeenMs = 20261224, 7, 1700000000000
	return g
}

// FindGrayDay follows the plugin's hash: FNV-1a 64 over {family, prefix_len,
// 0, 0, addr[16]} seeded with STATUS domain_hash_seed (04 7.6).
func TestFindGrayDay(t *testing.T) {
	img := grayDayState(t, SizeSTGrayDay, 8, make([]byte, SizeSTGrayDay*8))
	s, err := newStateFile(img)
	if err != nil {
		t.Fatal(err)
	}
	status := make([]byte, SizeSTStatus)
	copy(status, s.mem[s.sections[STSectionStatus].Off:])
	seed := binary.LittleEndian.Uint32(status[4:])
	a16 := netip.MustParseAddr("10.0.0.0").As16()
	var key [20]byte
	key[0], key[1] = 4, 24
	copy(key[4:], a16[:])
	slot := uint32(fnv1a64(seed, key[:])) & 7
	sec := s.sections[STSectionGrayDay]
	off := sec.Off + uint64(slot)*uint64(sec.Stride)
	o := s.mem[off : off+SizeSTGrayDay]
	binary.LittleEndian.PutUint32(o[0:], 2)
	binary.LittleEndian.PutUint32(o[4:], STFlagInUse)
	copy(o[8:24], a16[:])
	o[24], o[25] = 4, 24
	binary.LittleEndian.PutUint32(o[28:], 20261224)
	binary.LittleEndian.PutUint64(o[32:], 5)
	binary.LittleEndian.PutUint64(o[40:], 1234)
	gotSlot, g, err := s.FindGrayDay(netip.MustParseAddr("10.0.0.9"), 24)
	if err != nil || gotSlot != slot || g.Day != 20261224 || g.Queries != 5 || g.LastSeenMs != 1234 ||
		g.PrefixLen != 24 || g.Family != 4 {
		t.Fatalf("FindGrayDay = %d %+v %v (want slot %d)", gotSlot, g, err, slot)
	}
	if _, _, err := s.FindGrayDay(netip.MustParseAddr("10.0.0.9"), 32); !errors.Is(err, ErrNotFound) {
		t.Fatalf("address /32: %v, want ErrNotFound", err)
	}
}

// The GRAY_DAY section is required in 7.0; a missing section, a bad stride
// or a slot count that is not a power of two is refused.
func TestGrayDaySectionChecks(t *testing.T) {
	if _, err := newStateFile(grayDayState(t, 0, 0, nil)); err == nil {
		t.Fatal("missing GRAY_DAY section accepted")
	}
	if _, err := newStateFile(grayDayState(t, SizeSTGrayDay+8, 4, make([]byte, (SizeSTGrayDay+8)*4))); err == nil {
		t.Fatal("bad GRAY_DAY stride accepted")
	}
	if _, err := newStateFile(grayDayState(t, SizeSTGrayDay, 3, make([]byte, SizeSTGrayDay*3))); err == nil {
		t.Fatal("non-power-of-two GRAY_DAY count accepted")
	}
}
