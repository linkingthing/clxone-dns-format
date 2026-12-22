package format

import "encoding/binary"

// Topology index of glsb.snap 3.2 (01_glsb_snapshot.md 10.4): per topology
// group a hash table from source values to the rules that use them, a
// wildcard list of the rules that cannot be indexed, and per member use
// (domain member list, pool member list) the members meeting each distinct
// destination of the group's rules. All of it is computed from the encoded
// records, the way the plugin reads them; src/clxg_glsb.c checks the source
// part on load and falls back to the plain scan when it does not agree.

// GlsbTopoIdxGroupRec mirrors struct glsb_topo_idx_group.
type GlsbTopoIdxGroupRec struct {
	KeysOff    uint32
	KeysSlots  uint32
	WildOff    uint32
	WildCount  uint32
	Seed       uint32
	ClassCount uint32
	Kinds      uint8
	_          [7]byte
	V4Lens     uint64
	V6Lens     [3]uint64
}

// GlsbTopoKeyRec mirrors struct glsb_topo_key.
type GlsbTopoKeyRec struct {
	Kind       uint8
	Family     uint8
	PrefixLen  uint8
	_          uint8
	RulesOff   uint32
	RulesCount uint32
	_          uint32
	Key        [16]byte
}

// GlsbTopoDstUseRec mirrors struct glsb_topo_dst_use.
type GlsbTopoDstUseRec struct {
	BitsOff uint32
	Words   uint32
}

// Limits of the destination bitmaps: a member use whose bitmaps would take
// more words than topoDstUseMax gets none (the plugin then judges the
// destination conditions per member, as before), and so do the uses after
// the file's total reaches topoDstTotalMax.
const (
	topoDstUseMax   = 1 << 17 // 1 MiB
	topoDstTotalMax = 1 << 22 // 32 MiB
)

func mix64(x uint64) uint64 {
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	return x
}

// TopoKeyHash is clxg_topo_key_hash (10.4).
func TopoKeyHash(seed uint32, kind, family, plen uint8, key [16]byte) uint64 {
	a := binary.LittleEndian.Uint64(key[0:])
	b := binary.LittleEndian.Uint64(key[8:])
	h := mix64(uint64(seed) ^ (uint64(kind) | uint64(family)<<8 | uint64(plen)<<16) ^ 0x9e3779b97f4a7c15)
	h = mix64(h ^ a)
	return mix64(h ^ b)
}

// topoNetKey is clxg_topo_net_key over a 16-byte address (IPv4 mapped).
func topoNetKey(family uint8, bits int, addr [16]byte) [16]byte {
	var k [16]byte
	a := addr[:]
	n := 16
	if family == 4 {
		a, n = addr[12:], 4
	}
	for i := 0; i < n && bits > 0; i++ {
		keep := 8
		if bits < 8 {
			keep = bits
		}
		k[i] = a[i] & byte(0xFF<<(8-keep))
		bits -= keep
	}
	return k
}

func idKey(a, b uint32) [16]byte {
	var k [16]byte
	binary.LittleEndian.PutUint32(k[0:], a)
	binary.LittleEndian.PutUint32(k[4:], b)
	return k
}

type topoKeyID struct {
	kind, family, plen uint8
	key                [16]byte
}

type topoIndex struct {
	groups []GlsbTopoIdxGroupRec
	keys   []GlsbTopoKeyRec
	rules  []uint32
	class  []uint32
	uses   []GlsbTopoDstUseRec
	bits   []uint64
}

// encoded view of the records the index is computed from
type topoRecs struct {
	e     *glsbEnc
	rules []GlsbTopoRuleRec
	svcs  []GlsbServiceRec
	recs  []GlsbRecordRec
}

// The slices below return nil instead of panicking when an encoded offset
// or count is past the slice; BuildGlsb validates the records first, so the
// checks only guard against malformed input reaching this file.

func (t *topoRecs) conds(off uint32, n uint16) []GlsbTopoCondRec {
	if uint64(off)+uint64(n) > uint64(len(t.e.conds)) {
		return nil
	}
	return t.e.conds[off : off+uint32(n)]
}

func (t *topoRecs) ids(c GlsbTopoCondRec) []uint32 {
	if uint64(c.ValsOff)+uint64(c.ValsCount) > uint64(len(t.e.ids)) {
		return nil
	}
	return t.e.ids[c.ValsOff : c.ValsOff+c.ValsCount]
}

func (t *topoRecs) nets(c GlsbTopoCondRec) []GlsbNetRec {
	if uint64(c.ValsOff)+uint64(c.ValsCount) > uint64(len(t.e.nets)) {
		return nil
	}
	return t.e.nets[c.ValsOff : c.ValsOff+c.ValsCount]
}

// srcKeys returns the keys a rule's source is reached through, or nil and
// false when the rule goes into the wildcard list: some condition group has
// no plain (include) condition, or a plain condition of a kind other than
// network, region, operator, operator+region. Values that never match
// (stable number 0, operator 0 of operator+region) need no key.
func (t *topoRecs) srcKeys(r GlsbTopoRuleRec) ([]topoKeyID, bool) {
	cs := t.conds(r.SrcOff, r.SrcCount)
	if len(cs) == 0 {
		return nil, false
	}
	var keys []topoKeyID
	for i := 0; i < len(cs); {
		j := i
		plain := false
		for ; j < len(cs) && cs[j].Group == cs[i].Group; j++ {
			c := cs[j]
			if c.Negate != 0 {
				continue
			}
			plain = true
			switch uint16(c.Kind) {
			case GlsbCondNet:
				for _, n := range t.nets(c) {
					keys = append(keys, topoKeyID{uint8(GlsbCondNet), n.Family, n.PrefixLen,
						topoNetKey(n.Family, int(n.PrefixLen), n.Lo)})
				}
			case GlsbCondRegion, GlsbCondISP:
				for _, id := range t.ids(c) {
					if id != 0 {
						keys = append(keys, topoKeyID{uint8(c.Kind), 0, 0, idKey(id, 0)})
					}
				}
			case GlsbCondISPRegion:
				for _, id := range t.ids(c) {
					if id != 0 && c.ISP != 0 {
						keys = append(keys, topoKeyID{uint8(c.Kind), 0, 0, idKey(c.ISP, id)})
					}
				}
			default:
				return nil, false
			}
		}
		if !plain {
			return nil, false
		}
		i = j
	}
	return keys, true
}

// dstKey is a rule's destination as bytes: rules with the same key are one
// class and share their bitmaps.
func (t *topoRecs) dstKey(r GlsbTopoRuleRec) string {
	var b []byte
	for _, c := range t.conds(r.DstOff, r.DstCount) {
		b = append(b, byte(c.Kind), byte(c.Kind>>8), c.Negate, c.Group)
		b = binary.LittleEndian.AppendUint32(b, c.ISP)
		b = binary.LittleEndian.AppendUint32(b, c.ValsCount)
		if c.Kind == GlsbCondNet {
			for _, n := range t.nets(c) {
				b = append(b, n.Family, n.PrefixLen)
				b = append(b, n.Lo[:]...)
			}
		} else {
			for _, id := range t.ids(c) {
				b = binary.LittleEndian.AppendUint32(b, id)
			}
		}
	}
	return string(b)
}

// condSubject is clxg_cond_subject.
type condSubject struct {
	family  uint8
	addr    [16]byte
	region  [4]uint32
	isp     uint32
	dc      uint32
	service uint32
	pool    uint32
}

func netHas(n GlsbNetRec, family uint8, a [16]byte) bool {
	if n.Family != family {
		return false
	}
	start := 0
	if family == 4 {
		start = 12
	}
	bits := int(n.PrefixLen)
	for i := start; i < 16 && bits > 0; i++ {
		keep := 8
		if bits < 8 {
			keep = bits
		}
		m := byte(0xFF << (8 - keep))
		if a[i]&m != n.Lo[i]&m {
			return false
		}
		bits -= keep
	}
	return true
}

func idsHas(ids []uint32, v uint32) bool {
	if v == 0 {
		return false
	}
	for _, x := range ids {
		if x == v {
			return true
		}
	}
	return false
}

// condsMet is clxg_conds_met over encoded conditions (13.5).
func (t *topoRecs) condsMet(cs []GlsbTopoCondRec, s *condSubject) bool {
	if len(cs) == 0 {
		return true
	}
	for i := 0; i < len(cs); {
		hasPlain, anyPlain, failed := false, false, false
		j := i
		for ; j < len(cs) && cs[j].Group == cs[i].Group; j++ {
			c := cs[j]
			k := uint16(c.Kind)
			addrCond := k == GlsbCondNet || k == GlsbCondRegion || k == GlsbCondISP || k == GlsbCondISPRegion
			if s.family == 0 && addrCond {
				failed = true
				continue
			}
			var holds bool
			switch k {
			case GlsbCondNet:
				for _, n := range t.nets(c) {
					holds = holds || netHas(n, s.family, s.addr)
				}
			case GlsbCondISPRegion, GlsbCondRegion:
				if k == GlsbCondRegion || (s.isp != 0 && s.isp == c.ISP) {
					for _, r := range s.region {
						holds = holds || idsHas(t.ids(c), r)
					}
				}
			case GlsbCondISP:
				holds = idsHas(t.ids(c), s.isp)
			case GlsbCondDataCenter:
				holds = idsHas(t.ids(c), s.dc)
			case GlsbCondPool:
				holds = idsHas(t.ids(c), s.pool)
			case GlsbCondService:
				holds = idsHas(t.ids(c), s.service)
			}
			if c.Negate != 0 {
				failed = failed || holds
				continue
			}
			hasPlain = true
			anyPlain = anyPlain || holds
		}
		if !failed && (!hasPlain || anyPlain) {
			return true
		}
		i = j
	}
	return false
}

func (t *topoRecs) subject(m GlsbMemberRec, pool uint32) condSubject {
	s := condSubject{pool: pool}
	if m.Kind == GlsbMemberService {
		if uint64(m.Target) >= uint64(len(t.svcs)) {
			return s
		}
		v := t.svcs[m.Target]
		s.family, s.addr, s.region, s.isp, s.dc, s.service = v.Family, v.AnswerIP, v.Region, v.ISP, v.DataCenter, v.StableID
	} else {
		if uint64(m.Target) >= uint64(len(t.recs)) {
			return s
		}
		v := t.recs[m.Target]
		s.family, s.addr, s.region, s.isp, s.dc = v.Family, v.Addr, v.Region, v.ISP, v.DataCenter
	}
	return s
}

// buildTopoIndex computes the index sections (10.4) from the encoded
// records: groups and rules as written, members in MEMBERS order.
func buildTopoIndex(seed uint32, groups []GlsbTopoGroupRec, rules []GlsbTopoRuleRec, e *glsbEnc, doms []GlsbDomainRec,
	pools []GlsbPoolRec, svcs []GlsbServiceRec, recs []GlsbRecordRec, maxWords uint32) *topoIndex {
	total := uint64(topoDstTotalMax)
	if maxWords != 0 {
		total = uint64(maxWords)
	}
	t := &topoRecs{e: e, rules: rules, svcs: svcs, recs: recs}
	ti := &topoIndex{class: make([]uint32, len(rules))}
	// classRep[g][c]: a rule of class c of group g (its destination)
	classRep := make([][]GlsbTopoRuleRec, len(groups))
	for gi, g := range groups {
		ig := GlsbTopoIdxGroupRec{Seed: uint32(mix64(uint64(seed)<<32 | uint64(gi)))}
		lists := map[topoKeyID][]uint32{}
		var order []topoKeyID
		var wild []uint32
		classOf := map[string]uint32{}
		for p := uint32(0); p < g.RulesCount; p++ {
			if uint64(g.RulesOff)+uint64(p) >= uint64(len(rules)) {
				break
			}
			r := rules[g.RulesOff+p]
			dk := t.dstKey(r)
			c, ok := classOf[dk]
			if !ok {
				c = uint32(len(classOf))
				classOf[dk] = c
				classRep[gi] = append(classRep[gi], r)
			}
			ti.class[g.RulesOff+p] = c
			keys, ok := t.srcKeys(r)
			if !ok {
				wild = append(wild, p)
				continue
			}
			for _, k := range keys {
				l := lists[k]
				if len(l) > 0 && l[len(l)-1] == p {
					continue // same value twice in one rule
				}
				if l == nil {
					order = append(order, k)
				}
				lists[k] = append(l, p)
			}
		}
		ig.ClassCount = uint32(len(classOf))
		ig.WildOff, ig.WildCount = uint32(len(ti.rules)), uint32(len(wild))
		ti.rules = append(ti.rules, wild...)
		ig.KeysOff = uint32(len(ti.keys))
		if len(order) > 0 {
			ig.KeysSlots = slotsFor(len(order))
			tab := make([]GlsbTopoKeyRec, ig.KeysSlots)
			mask := ig.KeysSlots - 1
			for _, k := range order {
				ig.Kinds |= 1 << k.kind
				if k.kind == uint8(GlsbCondNet) {
					if k.family == 4 {
						ig.V4Lens |= 1 << k.plen
					} else {
						ig.V6Lens[k.plen/64] |= 1 << (k.plen % 64)
					}
				}
				i := uint32(TopoKeyHash(ig.Seed, k.kind, k.family, k.plen, k.key)) & mask
				for tab[i].Kind != 0 {
					i = (i + 1) & mask
				}
				l := lists[k]
				tab[i] = GlsbTopoKeyRec{Kind: k.kind, Family: k.family, PrefixLen: k.plen, Key: k.key,
					RulesOff: uint32(len(ti.rules)), RulesCount: uint32(len(l))}
				ti.rules = append(ti.rules, l...)
			}
			ti.keys = append(ti.keys, tab...)
		}
		ti.groups = append(ti.groups, ig)
	}

	// Destination bitmaps: domains, then pools.
	use := func(group uint32, off, count uint32, pool uint32) GlsbTopoDstUseRec {
		u := GlsbTopoDstUseRec{BitsOff: GlsbNone}
		if group == GlsbNone || count == 0 || uint64(group) >= uint64(len(classRep)) {
			return u
		}
		words := (count + 63) / 64
		need := uint64(len(classRep[group])) * uint64(words)
		if need == 0 || need > topoDstUseMax || uint64(len(ti.bits))+need > total {
			return u
		}
		u.BitsOff, u.Words = uint32(len(ti.bits)), words
		for _, r := range classRep[group] {
			dst := t.conds(r.DstOff, r.DstCount)
			w := make([]uint64, words)
			for k := uint32(0); k < count; k++ {
				if uint64(off)+uint64(k) >= uint64(len(e.member)) {
					continue
				}
				s := t.subject(e.member[off+k], pool)
				if t.condsMet(dst, &s) {
					w[k/64] |= 1 << (k % 64)
				}
			}
			ti.bits = append(ti.bits, w...)
		}
		return u
	}
	// Pools take their share of the budget first (a pool's list serves
	// every domain that references it); the section lists domains first.
	var pu []GlsbTopoDstUseRec
	for _, p := range pools {
		pu = append(pu, use(p.Alg.TopoGroup, p.MembersOff, p.MembersCount, p.StableID))
	}
	for _, d := range doms {
		ti.uses = append(ti.uses, use(d.Alg.TopoGroup, d.MembersOff, d.MembersCount, 0))
	}
	ti.uses = append(ti.uses, pu...)
	return ti
}
