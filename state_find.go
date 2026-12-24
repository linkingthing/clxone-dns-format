//go:build unix

package format

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
)

// ErrNotFound means FindOnline found no entry for the address or subnet.
var ErrNotFound = errors.New("no such entry")

// FindOnline looks up the ONLINE entry of an address (prefixLen 0, or the
// full length 32 / 128) or of a subnet (a shorter prefixLen; addr is masked
// to it) the way the plugin does (04_state_file.md 4, src/clxg_state.c
// clxg_st_online): the key is {family, prefix_len, subnet, 0, addr[16]}
// hashed with FNV-1a 64 seeded with STATUS domain_hash_seed; linear probing
// from hash & (slots-1) stops at a never-used slot (flags 0), passes over
// tombstones, and looks at no more than every slot once. An IPv4-mapped IPv6
// address is taken as IPv4, as the plugin does with packet sources.
//
// The entry is copied under its seqlock. Returns the slot and the copy,
// ErrNotFound, or ErrBusy when the matching slot kept changing.
func (s *StateFile) FindOnline(addr netip.Addr, prefixLen int) (uint32, STOnline, error) {
	var o STOnline
	if !addr.IsValid() {
		return 0, o, fmt.Errorf("invalid address")
	}
	addr = addr.Unmap()
	fam, full := uint8(6), 128
	if addr.Is4() {
		fam, full = 4, 32
	}
	if prefixLen == 0 {
		prefixLen = full
	}
	if prefixLen < 0 || prefixLen > full {
		return 0, o, fmt.Errorf("prefix /%d out of range for IPv%d", prefixLen, fam)
	}
	p, err := addr.Prefix(prefixLen)
	if err != nil {
		return 0, o, err
	}
	a16 := p.Addr().As16() // IPv4 as ::ffff:a.b.c.d (00_common.md 3.8)
	subnet := uint8(0)
	if prefixLen < full {
		subnet = 1
	}
	var key [20]byte
	key[0], key[1], key[2] = fam, uint8(prefixLen), subnet
	copy(key[4:], a16[:])

	st, err := s.Status()
	if err != nil {
		return 0, o, err
	}
	sec := s.sections[STSectionOnline]
	n := sec.Count
	if n == 0 || n&(n-1) != 0 {
		return 0, o, fmt.Errorf("ONLINE slot count %d not a power of two", n)
	}
	mask := n - 1
	i := uint32(fnv1a64(st.DomainHashSeed, key[:])) & mask
	busy := false
	for k := uint32(0); k < n; k, i = k+1, (i+1)&mask {
		off := sec.Off + uint64(i)*uint64(sec.Stride)
		f := atomic.LoadUint32(s.u32(off + 4))
		if f == 0 {
			break // never used: the end of the chain
		}
		if f&STFlagInUse == 0 {
			continue // tombstone
		}
		// Key fields of an in-use entry do not change; check them before copying.
		e := s.mem[off : off+SizeSTOnline]
		if e[24] != fam || e[25] != uint8(prefixLen) || (f&OnlineSubnet != 0) != (subnet != 0) ||
			!bytes.Equal(e[8:24], a16[:]) {
			continue
		}
		if err := s.copySeq(off, SizeSTOnline, &o); err != nil {
			busy = true
			continue
		}
		// The slot may have been reused between the check and the copy.
		if o.Flags&STFlagInUse == 0 || o.Family != fam || o.PrefixLen != uint8(prefixLen) || o.Addr != a16 ||
			(o.Flags&OnlineSubnet != 0) != (subnet != 0) {
			continue
		}
		return i, o, nil
	}
	if busy {
		return 0, STOnline{}, ErrBusy
	}
	return 0, STOnline{}, ErrNotFound
}

// FindGrayDay looks up the GRAY_DAY row of an address (prefixLen 0 or the
// full length 32/128) or of a network (a shorter prefixLen; addr is masked
// to it) the way the plugin does (04 7.6, src/clxg_state.c
// clxg_st_gray_day_find): the key is {family, prefix_len, 0, 0, addr[16]}
// hashed with FNV-1a 64 seeded with STATUS domain_hash_seed; linear probing
// from hash & (slots-1) stops at a never-used slot (flags 0), passes over
// tombstones, and looks at no more than every slot once.  The row is copied
// under its seqlock.  Returns the slot and the copy, ErrNotFound, or ErrBusy
// when the matching slot kept changing.
func (s *StateFile) FindGrayDay(addr netip.Addr, prefixLen int) (uint32, STGrayDay, error) {
	var g STGrayDay
	if !addr.IsValid() {
		return 0, g, fmt.Errorf("invalid address")
	}
	addr = addr.Unmap()
	fam, full := uint8(6), 128
	if addr.Is4() {
		fam, full = 4, 32
	}
	if prefixLen == 0 {
		prefixLen = full
	}
	if prefixLen < 0 || prefixLen > full {
		return 0, g, fmt.Errorf("prefix /%d out of range for IPv%d", prefixLen, fam)
	}
	p, err := addr.Prefix(prefixLen)
	if err != nil {
		return 0, g, err
	}
	a16 := p.Addr().As16()
	var key [20]byte
	key[0], key[1] = fam, uint8(prefixLen)
	copy(key[4:], a16[:])

	st, err := s.Status()
	if err != nil {
		return 0, g, err
	}
	sec := s.sections[STSectionGrayDay]
	n := sec.Count
	if n == 0 || n&(n-1) != 0 {
		return 0, g, fmt.Errorf("GRAY_DAY slot count %d not a power of two", n)
	}
	mask := n - 1
	i := uint32(fnv1a64(st.DomainHashSeed, key[:])) & mask
	busy := false
	for k := uint32(0); k < n; k, i = k+1, (i+1)&mask {
		off := sec.Off + uint64(i)*uint64(sec.Stride)
		f := atomic.LoadUint32(s.u32(off + 4))
		if f == 0 {
			break // never used: the end of the chain
		}
		if f&STFlagInUse == 0 || f&STFlagTombstone != 0 {
			continue
		}
		e := s.mem[off : off+SizeSTGrayDay]
		if e[24] != fam || e[25] != uint8(prefixLen) || !bytes.Equal(e[8:24], a16[:]) {
			continue
		}
		if err := s.copySeq(off, SizeSTGrayDay, &g); err != nil {
			busy = true
			continue
		}
		if g.Flags&(STFlagInUse|STFlagTombstone) != STFlagInUse || g.Family != fam || g.PrefixLen != uint8(prefixLen) || g.Addr != a16 {
			continue
		}
		return i, g, nil
	}
	if busy {
		return 0, STGrayDay{}, ErrBusy
	}
	return 0, STGrayDay{}, ErrNotFound
}

// Cache copies CACHE slot i (04_state_file.md 6) under its seqlock.
func (s *StateFile) Cache(i uint32) (STCache, error) {
	var v STCache
	return v, s.entry(STSectionCache, i, SizeSTCache, &v)
}
