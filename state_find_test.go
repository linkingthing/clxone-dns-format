//go:build unix

package format

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"net/netip"
	"testing"
	"unsafe"
)

// fakeState builds an empty state.dat image (the layout clxg_st_create
// makes) with an ONLINE table of `slots` slots and the given hash seed.
func fakeState(t *testing.T, slots uint32, seed uint32) *StateFile {
	t.Helper()
	s, err := newStateFile(fakeStateImage(t, slots, seed))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// fakeStateImage is the file image behind fakeState.
func fakeStateImage(t *testing.T, slots uint32, seed uint32) []byte {
	t.Helper()
	status := make([]byte, SizeSTStatus)
	binary.LittleEndian.PutUint32(status[4:], seed)
	ring := func(stride, n uint32) []byte {
		b := make([]byte, STRingHeaderSize+int(stride*n))
		return b // head 0: no event written yet (state.dat 6.0)
	}
	b := New(FileState, StateFormatMajor, StateFormatMinor, 1, "find-test").
		AddScalar(STSectionStatus, status).
		AddSection(STSectionOnline, SectionRequired, SizeSTOnline, slots, make([]byte, SizeSTOnline*int(slots))).
		AddSection(STSectionGrayDay, SectionRequired, SizeSTGrayDay, 4, make([]byte, SizeSTGrayDay*4)).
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
	img, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	return img
}

type ent struct {
	p      netip.Prefix
	subnet bool
	slot   uint32
}

// insert puts an entry where the plugin would (clxg_st_online, written out
// again here from 04 section 2: FNV-1a 64 over {family, prefix, subnet, 0,
// addr16}, linear probing to the first never-used slot).
func insert(t *testing.T, s *StateFile, p netip.Prefix, subnet bool) uint32 {
	t.Helper()
	a := p.Masked().Addr()
	fam := byte(6)
	if a.Is4() {
		fam = 4
	}
	sub := byte(0)
	if subnet {
		sub = 1
	}
	a16 := a.As16()
	key := append([]byte{fam, byte(p.Bits()), sub, 0}, a16[:]...)
	h := uint64(0xcbf29ce484222325) ^ uint64(binary.LittleEndian.Uint32(s.mem[s.sections[STSectionStatus].Off+4:]))
	for _, c := range key {
		h ^= uint64(c)
		h *= 0x100000001b3
	}
	sec := s.sections[STSectionOnline]
	for k, i := uint32(0), uint32(h)&(sec.Count-1); k < sec.Count; k, i = k+1, (i+1)&(sec.Count-1) {
		e := s.mem[sec.Off+uint64(i)*SizeSTOnline:][:SizeSTOnline]
		if binary.LittleEndian.Uint32(e[4:]) != 0 {
			continue
		}
		fl := STFlagInUse
		if subnet {
			fl |= OnlineSubnet
		}
		binary.LittleEndian.PutUint32(e[4:], fl)
		copy(e[8:24], a16[:])
		e[24], e[25] = fam, byte(p.Bits())
		binary.LittleEndian.PutUint64(e[96:], uint64(i)+1000) // total_queries, to tell entries apart
		e[27] = uint8(i % 16)                                 // ban_reason (3.1), to test the decoding
		return i
	}
	t.Fatalf("table full inserting %v", p)
	return 0
}

// ban_reason (3.1, 12-07) sits in the byte that was padding at offset 27.
func TestSTOnlineBanReason(t *testing.T) {
	var o STOnline
	if unsafe.Offsetof(o.BanReason) != 27 || unsafe.Sizeof(o) != SizeSTOnline || BanReasonNone != 0xFF {
		t.Errorf("BanReason offset %d, size %d, none %#x", unsafe.Offsetof(o.BanReason), unsafe.Sizeof(o),
			BanReasonNone)
	}
}

func TestFindOnline(t *testing.T) {
	for _, seed := range []uint32{0, 1, 0xdeadbeef} {
		t.Run(fmt.Sprint(seed), func(t *testing.T) { findOnline(t, seed) })
	}
}

func findOnline(t *testing.T, seed uint32) {
	s := fakeState(t, 64, seed)
	r := rand.New(rand.NewSource(int64(seed)))
	var es []ent
	for len(es) < 44 {
		var p netip.Prefix
		switch r.Intn(4) {
		case 0:
			p = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(r.Intn(4)), byte(r.Intn(4)), byte(r.Intn(4))}), 32)
		case 1:
			p = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(r.Intn(4)), byte(r.Intn(4)), 0}), 24)
		case 2:
			p = netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 0, byte(r.Intn(4)), 15: byte(r.Intn(4))}), 128)
		default:
			p = netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 0, byte(r.Intn(4))}), 56)
		}
		dup := false
		for _, e := range es {
			dup = dup || e.p == p
		}
		if dup {
			continue
		}
		sub := p.Bits() != p.Addr().BitLen()
		es = append(es, ent{p, sub, insert(t, s, p, sub)})
	}
	// Tombstone every 5th: lookups must pass over it, and not find it.
	sec := s.sections[STSectionOnline]
	for i := range es {
		if i%5 == 0 {
			binary.LittleEndian.PutUint32(s.mem[sec.Off+uint64(es[i].slot)*SizeSTOnline+4:], STFlagTombstone)
		}
	}
	for i, e := range es {
		slot, o, err := s.FindOnline(e.p.Addr(), e.p.Bits())
		if i%5 == 0 {
			if !errors.Is(err, ErrNotFound) {
				t.Errorf("%v tombstoned: slot %d err %v", e.p, slot, err)
			}
			continue
		}
		if err != nil || slot != e.slot || o.TotalQueries != uint64(e.slot)+1000 || o.PrefixLen != uint8(e.p.Bits()) ||
			o.BanReason != uint8(e.slot%16) {
			t.Errorf("%v: slot %d (want %d) err %v total %d", e.p, slot, e.slot, err, o.TotalQueries)
		}
		if !e.subnet {
			// IPv4-mapped IPv6 input and prefix 0 mean the same address
			a := e.p.Addr()
			if a.Is4() {
				a = netip.AddrFrom16(a.As16())
			}
			if s2, _, err := s.FindOnline(a, 0); err != nil || s2 != e.slot {
				t.Errorf("%v as %v /0: slot %d err %v", e.p, a, s2, err)
			}
		} else {
			// any address inside the subnet finds the subnet entry
			a := e.p.Addr().As16()
			a[15] |= 7
			if s2, _, err := s.FindOnline(netip.AddrFrom16(a).Unmap(), e.p.Bits()); err != nil || s2 != e.slot {
				t.Errorf("%v from inside: slot %d err %v", e.p, s2, err)
			}
		}
	}
	// Not inserted: same address with another prefix, unknown addresses.
	for _, x := range []netip.Prefix{netip.MustParsePrefix("10.9.9.9/32"), netip.MustParsePrefix("10.0.0.0/16"),
		netip.MustParsePrefix("2001:db8:7::/56")} {
		if _, _, err := s.FindOnline(x.Addr(), x.Bits()); !errors.Is(err, ErrNotFound) {
			t.Errorf("%v: %v, want not found", x, err)
		}
	}
	if _, _, err := s.FindOnline(netip.MustParseAddr("10.0.0.1"), 33); err == nil {
		t.Error("prefix 33 accepted")
	}
	if _, _, err := s.FindOnline(netip.Addr{}, 0); err == nil {
		t.Error("invalid address accepted")
	}
	// An entry whose seqlock stays odd is reported busy, not as missing.
	e := es[1]
	seq := s.mem[sec.Off+uint64(e.slot)*SizeSTOnline:]
	binary.LittleEndian.PutUint32(seq, 1)
	if _, _, err := s.FindOnline(e.p.Addr(), e.p.Bits()); !errors.Is(err, ErrBusy) {
		t.Errorf("odd seq: %v, want ErrBusy", err)
	}
	binary.LittleEndian.PutUint32(seq, 2)
	// A full table without a never-used slot: every slot looked at once.
	for i := uint32(0); i < sec.Count; i++ {
		f := s.mem[sec.Off+uint64(i)*SizeSTOnline+4:]
		if binary.LittleEndian.Uint32(f) == 0 {
			binary.LittleEndian.PutUint32(f, STFlagTombstone)
		}
	}
	if _, _, err := s.FindOnline(netip.MustParseAddr("10.9.9.9"), 32); !errors.Is(err, ErrNotFound) {
		t.Errorf("full table: %v", err)
	}
	if slot, _, err := s.FindOnline(es[2].p.Addr(), es[2].p.Bits()); err != nil || slot != es[2].slot {
		t.Errorf("full table, present entry: %d %v", slot, err)
	}
}
