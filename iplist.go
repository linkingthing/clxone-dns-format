package format

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// Online IP lists of sec.snap (next/schema/05_sec.md 3.4): the blacklist,
// the whitelist and the manual bans of the management ("在线访问" →
// IP黑名单 / IP白名单 / 手动封禁), one element per single address or network
// (prefix length, 4.0, 11-26). The agent puts every element it holds into
// SecParams.IPLists; the plugin indexes them when it loads the file and
// checks the packet source of every query against them (05_sec.md 8.4
// step 3: the lists take the longest prefix in effect, then the entry bans
// of state.dat; 5.0, plan 23). The C side (src/clxg_sec.h struct
// sec_ip_list) is the authority.

const (
	// SecSectionIPLists is the optional section of the lists (3.3); absent
	// or empty: no lists.
	SecSectionIPLists uint32 = 18
	// SizeSecIPList is the size of one element (struct sec_ip_list).
	SizeSecIPList = 32
	// IPListMaxEntries is the most elements the plugin accepts
	// (CLXG_IPL_MAX); a larger section makes it reject the whole file.
	// The management allows 10000 per list (14_limits items 28, 29).
	IPListMaxEntries = 131072
)

// Kinds of a list element (sec_ip_list.kind).
const (
	IPListBlack     uint8 = 1 // REFUSED
	IPListWhite     uint8 = 2 // skips every security check
	IPListManualBan uint8 = 3 // denied (REFUSED) until BanUntilMs
)

// SecIPList is one list element, byte for byte struct sec_ip_list.
// Build it with NewSecIPList or NewSecIPListAddr.
type SecIPList struct {
	Family uint8 // 4 / 6
	Kind   uint8 // IPList*
	// PrefixLen (4.0, 11-26) is in the family's own bits: IPv4 1~32, IPv6
	// 1~128; a single address has 32 / 128. The host bits of Addr are 0.
	PrefixLen uint8
	_pad0     [5]byte
	// BanUntilMs is the end of a manual ban: absolute CLOCK_REALTIME
	// milliseconds (the management's expiry time). The plugin applies the
	// ban while now < BanUntilMs, so an expired element does nothing even
	// before the management deletes it. 0 for the other kinds.
	BanUntilMs uint64
	Addr       [16]byte // network address; IPv4 as ::ffff:a.b.c.d
}

// NewSecIPList makes the element of the network addr/prefixLen, prefixLen
// in addr's family (IPv4 1~32, IPv6 1~128). An IPv4-mapped IPv6 address
// (::ffff:a.b.c.d) is taken as the IPv4 address, as the plugin sees IPv4
// clients, with an IPv4 prefix length; a zone, a prefix length out of range
// and host bits that are not 0 are errors. banUntilMs is only kept for a
// manual ban.
func NewSecIPList(addr netip.Addr, prefixLen uint8, kind uint8, banUntilMs uint64) (SecIPList, error) {
	var e SecIPList
	if !addr.IsValid() || addr.Zone() != "" {
		return e, fmt.Errorf("ip list: invalid address %v", addr)
	}
	if kind != IPListBlack && kind != IPListWhite && kind != IPListManualBan {
		return e, fmt.Errorf("ip list: kind %d", kind)
	}
	addr = addr.Unmap()
	if prefixLen == 0 || int(prefixLen) > addr.BitLen() {
		return e, fmt.Errorf("ip list: %v/%d: prefix length out of range", addr, prefixLen)
	}
	if p, _ := addr.Prefix(int(prefixLen)); p.Addr() != addr {
		return e, fmt.Errorf("ip list: %v/%d: host bits set (%v)", addr, prefixLen, p)
	}
	e.Family, e.Kind, e.PrefixLen, e.Addr = 6, kind, prefixLen, addr.As16()
	if addr.Is4() {
		e.Family = 4
	}
	if kind == IPListManualBan {
		e.BanUntilMs = banUntilMs
	}
	return e, nil
}

// NewSecIPListAddr is NewSecIPList of the single address addr (prefix
// length 32 / 128).
func NewSecIPListAddr(addr netip.Addr, kind uint8, banUntilMs uint64) (SecIPList, error) {
	return NewSecIPList(addr, uint8(addr.Unmap().BitLen()), kind, banUntilMs)
}

// IP returns the element's (network) address (IPv4 unmapped).
func (e *SecIPList) IP() netip.Addr {
	a := netip.AddrFrom16(e.Addr)
	if e.Family == 4 {
		return a.Unmap()
	}
	return a
}

// Prefix returns the element as a prefix (IPv4 unmapped).
func (e *SecIPList) Prefix() netip.Prefix {
	return netip.PrefixFrom(e.IP(), int(e.PrefixLen))
}

func checkSecIPList(e *SecIPList) error {
	if e.Kind != IPListBlack && e.Kind != IPListWhite && e.Kind != IPListManualBan {
		return fmt.Errorf("ip list: kind %d", e.Kind)
	}
	bits := 128
	switch e.Family {
	case 4:
		if !netip.AddrFrom16(e.Addr).Is4In6() {
			return fmt.Errorf("ip list: IPv4 element %x not ::ffff:a.b.c.d", e.Addr)
		}
		bits = 32
	case 6:
	default:
		return fmt.Errorf("ip list: family %d", e.Family)
	}
	if e.PrefixLen == 0 || int(e.PrefixLen) > bits {
		return fmt.Errorf("ip list: family %d prefix length %d", e.Family, e.PrefixLen)
	}
	if p, _ := e.IP().Prefix(int(e.PrefixLen)); p.Addr() != e.IP() {
		return fmt.Errorf("ip list: %v/%d: host bits set", e.IP(), e.PrefixLen)
	}
	return nil
}

// EncodeSecIPLists is the IP_LISTS section image of list, in the given
// order (the order does not matter to the plugin; duplicates are allowed
// and merged).
func EncodeSecIPLists(list []SecIPList) ([]byte, error) {
	if len(list) > IPListMaxEntries {
		return nil, fmt.Errorf("ip list: %d elements, at most %d", len(list), IPListMaxEntries)
	}
	b := make([]byte, len(list)*SizeSecIPList)
	for i := range list {
		e := &list[i]
		if err := checkSecIPList(e); err != nil {
			return nil, err
		}
		o := b[i*SizeSecIPList:]
		o[0], o[1], o[2] = e.Family, e.Kind, e.PrefixLen
		binary.LittleEndian.PutUint64(o[8:], e.BanUntilMs)
		copy(o[16:32], e.Addr[:])
	}
	return b, nil
}

func addIPListSection(b *Builder, list []SecIPList) error {
	if len(list) == 0 {
		return nil
	}
	data, err := EncodeSecIPLists(list)
	if err != nil {
		return err
	}
	b.AddSection(SecSectionIPLists, 0, SizeSecIPList, uint32(len(list)), data)
	return nil
}

// Result bits of IPListLookup (the plugin's CLXG_IPL_F_*). The three Hit
// bits are the kinds that cover the address (the plugin's "cover kinds",
// used for the per-node display); IPListEff* (5.0, 11-27) is the kind in
// effect: the kinds of the longest prefix that is a hit, black before white
// before a running manual ban at the same length, at most one bit.
const (
	IPListHitBlack  uint8 = 1 << 0
	IPListHitWhite  uint8 = 1 << 1
	IPListHitBanned uint8 = 1 << 2 // a manual ban with nowMs < BanUntilMs
	IPListEffBlack  uint8 = 1 << 3
	IPListEffWhite  uint8 = 1 << 4
	IPListEffBanned uint8 = 1 << 5
)

// IPListLookupEff is the reference of the plugin's list lookup (05_sec.md
// 3.4 rule 5, 5.0): the kinds covering addr at nowMs (the Hit bits), the
// kind in effect (one Eff bit or 0), and the latest end of the manual bans
// covering it (0: none). An element covers addr when the families are equal
// and addr is in the element's network (prefix match; an IPv4 client only
// matches IPv4 elements, an IPv6 client, also ::ffff:a.b.c.d, only IPv6
// ones; the caller passes IPv4 clients unmapped or mapped, both are IPv4
// here). An element is a hit at its length when it is a blacklist or a
// whitelist element, or a manual ban still running (nowMs < BanUntilMs);
// the longest length with a hit decides, and at equal lengths black comes
// before white before a manual ban. An expired manual ban is no hit at its
// own length; shorter elements still are. Elements of unknown kinds, and
// elements the plugin would reject, are ignored.
//
// It walks the whole list (the definition); IPListIndex gives the same
// result with one map lookup per prefix length that occurs.
func IPListLookupEff(list []SecIPList, addr netip.Addr, nowMs uint64) (hits, effective uint8, banUntilMs uint64) {
	if !addr.IsValid() {
		return 0, 0, 0
	}
	addr = addr.Unmap()
	fam := uint8(6)
	if addr.Is4() {
		fam = 4
	}
	var best uint8
	for i := range list {
		e := &list[i]
		if e.Family != fam || e.PrefixLen == 0 || int(e.PrefixLen) > addr.BitLen() || !e.Prefix().Contains(addr) {
			continue
		}
		if e.Kind == IPListManualBan && e.BanUntilMs > banUntilMs {
			banUntilMs = e.BanUntilMs
		}
		act := ipListActive(e, nowMs)
		if act == 0 {
			continue
		}
		hits |= act
		if e.PrefixLen > best {
			best, effective = e.PrefixLen, act
		} else if e.PrefixLen == best {
			effective |= act
		}
	}
	return hits, ipListEff(effective), banUntilMs
}

// IPListLookup is IPListLookupEff without the kind in effect (the cover
// kinds only, the result the plugin mirrors to the online entry).
func IPListLookup(list []SecIPList, addr netip.Addr, nowMs uint64) (hits uint8, banUntilMs uint64) {
	hits, _, banUntilMs = IPListLookupEff(list, addr, nowMs)
	return hits, banUntilMs
}

// ipListActive is the hit of one covering element at nowMs: its kind bit,
// or 0 for a manual ban that has ended.
func ipListActive(e *SecIPList, nowMs uint64) uint8 {
	switch e.Kind {
	case IPListBlack:
		return IPListHitBlack
	case IPListWhite:
		return IPListHitWhite
	case IPListManualBan:
		if e.BanUntilMs > nowMs {
			return IPListHitBanned
		}
	}
	return 0
}

// ipListEff turns the kinds active at the longest length into the one in
// effect: black, then white, then a manual ban.
func ipListEff(active uint8) uint8 {
	switch {
	case active&IPListHitBlack != 0:
		return IPListEffBlack
	case active&IPListHitWhite != 0:
		return IPListEffWhite
	case active&IPListHitBanned != 0:
		return IPListEffBanned
	}
	return 0
}

// ipListMerge adds one element to the kinds and latest end of its index
// key (all elements of a key share the family, prefix length and network).
func ipListMerge(kinds uint8, until uint64, e *SecIPList) (uint8, uint64) {
	switch e.Kind {
	case IPListBlack:
		kinds |= IPListHitBlack
	case IPListWhite:
		kinds |= IPListHitWhite
	case IPListManualBan:
		kinds |= IPListHitBanned
		if e.BanUntilMs > until {
			until = e.BanUntilMs
		}
	}
	return kinds, until
}

// IPListIndex is the plugin's index of the lists (05_sec.md 3.4 rule 5):
// per family and prefix length, a map of the masked addresses with the
// kinds and the latest manual ban end; a lookup masks the address once
// per prefix length that occurs in its family.
type IPListIndex struct {
	lens [2][]int // per family (0 IPv4, 1 IPv6), the prefix lengths that occur
	m    map[ipListKey]ipListVal
}

type ipListKey struct {
	fam, plen uint8
	addr      netip.Addr
}

type ipListVal struct {
	kinds uint8
	until uint64
}

// NewIPListIndex indexes list; elements IPListLookup ignores are left out.
func NewIPListIndex(list []SecIPList) *IPListIndex {
	x := &IPListIndex{m: make(map[ipListKey]ipListVal)}
	var seen [2][129]bool
	for i := range list {
		e := &list[i]
		if (e.Family != 4 && e.Family != 6) || e.Kind < IPListBlack || e.Kind > IPListManualBan {
			continue
		}
		f := 0
		if e.Family == 6 {
			f = 1
		}
		if e.PrefixLen == 0 || int(e.PrefixLen) > e.IP().BitLen() {
			continue
		}
		p := e.Prefix().Masked()
		k := ipListKey{e.Family, e.PrefixLen, p.Addr()}
		v := x.m[k]
		v.kinds, v.until = ipListMerge(v.kinds, v.until, e)
		x.m[k] = v
		if !seen[f][e.PrefixLen] {
			seen[f][e.PrefixLen] = true
			x.lens[f] = append(x.lens[f], int(e.PrefixLen))
		}
	}
	return x
}

// LookupEff is IPListLookupEff over the indexed list (the same result,
// with one map lookup per prefix length that occurs in addr's family).
func (x *IPListIndex) LookupEff(addr netip.Addr, nowMs uint64) (hits, effective uint8, banUntilMs uint64) {
	if !addr.IsValid() {
		return 0, 0, 0
	}
	addr = addr.Unmap()
	fam, f := uint8(6), 1
	if addr.Is4() {
		fam, f = 4, 0
	}
	var best uint8
	for _, l := range x.lens[f] {
		p, _ := addr.Prefix(l)
		v, ok := x.m[ipListKey{fam, uint8(l), p.Addr()}]
		if !ok {
			continue
		}
		if v.until > banUntilMs {
			banUntilMs = v.until
		}
		act := v.kinds & (IPListHitBlack | IPListHitWhite)
		if v.kinds&IPListHitBanned != 0 && v.until > nowMs {
			act |= IPListHitBanned
		}
		if act == 0 {
			continue
		}
		hits |= act
		if uint8(l) > best {
			best, effective = uint8(l), act
		} else if uint8(l) == best {
			effective |= act
		}
	}
	return hits, ipListEff(effective), banUntilMs
}

// Lookup is LookupEff without the kind in effect (the cover kinds only).
func (x *IPListIndex) Lookup(addr netip.Addr, nowMs uint64) (hits uint8, banUntilMs uint64) {
	hits, _, banUntilMs = x.LookupEff(addr, nowMs)
	return hits, banUntilMs
}

// OnlineListFlags are the st_online.flags bits that show, per node, what
// the lists loaded by that node's plugin say about the entry's address
// (04_state_file.md 4, 11-25): OnlineWhite, OnlineBlack, OnlineLocked
// (manual ban running). They mirror sec.snap; the checks do not read them.
const OnlineListFlags = OnlineWhite | OnlineBlack | OnlineLocked
