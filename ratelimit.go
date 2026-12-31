package format

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Rate limit rules of sec.snap (next/schema/05_sec.md 11, format 2.1).
// The C side (src/clxg_sec.h, src/clxg_ratelimit.c) is the authority.

const (
	SecSectionRateInfo  uint32 = 10
	SecSectionRateRules uint32 = 11
	SecSectionRateNets  uint32 = 12
	SecSectionRateGeo   uint32 = 13
	SecSectionRateNames uint32 = 14
	SecSectionRateRefs  uint32 = 15
	SecSectionRateBlob  uint32 = 16
	// SecSectionRateRuleNames (3.1, 11-23) holds one 64-byte NUL-padded
	// name per rule, in RATE_RULES order, cut to 63 bytes (TruncUTF8):
	// the plugin copies it into rate limit events (04 8.3 type 8).
	SecSectionRateRuleNames uint32 = 17

	SizeSecRateInfo     = 96
	SizeSecRateRule     = 32
	SizeSecRateNet      = 32
	SizeSecRateGeo      = 16
	SizeSecRateName     = 24
	SizeSecRateRuleName = 64

	// RateMaxRules is the most rules a file may hold (CLXG_RL_MAX_RULES).
	RateMaxRules = 16384
	// RateDefaultBucketSlots is the plugin's bucket table size when the
	// file says 0.
	RateDefaultBucketSlots = 65536
)

// Source kinds and modes (05_sec.md 11.1).
const (
	RateSrcAny    uint8 = 1
	RateSrcIP     uint8 = 2
	RateSrcNet    uint8 = 3
	RateSrcRegion uint8 = 4
	RateSrcISP    uint8 = 5

	RateModePerIP uint8 = 1
	RateModeTotal uint8 = 2

	RateGeoRegion    uint8 = 1
	RateGeoISP       uint8 = 2
	RateGeoRegionNot uint8 = 3 // an excluded region (sec.snap 5.1, user 12-03)
)

// On-disk records (src/clxg_sec.h).
type SecRateInfo struct {
	RuleCount    uint32
	NetSlots     uint32
	GeoCount     uint32
	NameSlots    uint32
	RefCount     uint32
	BucketSlots  uint32
	NetSeed      uint32
	NameSeed     uint32
	AnyRefsOff   uint32
	AnyRefsCount uint32
	V4Plens      [8]byte
	V6Plens      [24]byte
	_            [24]byte
}

type SecRateRule struct {
	RuleID  uint32
	QPS     uint32
	Mode    uint8
	Action  uint8
	SrcKind uint8
	DomAny  uint8
	_       [20]byte
}

type SecRateNet struct {
	Family    uint8
	PrefixLen uint8
	_         [2]byte
	RefsOff   uint32
	RefsCount uint32
	_         uint32
	Addr      [16]byte
}

type SecRateGeo struct {
	Kind      uint8
	_         [3]byte
	ID        uint32
	RefsOff   uint32
	RefsCount uint32
}

// SecRateRuleName is one RATE_RULE_NAMES entry (3.1).
type SecRateRuleName struct {
	Name [SizeSecRateRuleName]byte
}

type SecRateName struct {
	Hash      uint64
	NameOff   uint32
	NameLen   uint16
	Wild      uint8
	_         uint8
	RefsOff   uint32
	RefsCount uint32
}

// RateRule is one rule as the agent hands it over. Nets holds the IP and
// network sources (an address is a /32 or /128), Regions the region stable
// ids (any level) a geo source contains, NotRegions the ones it excludes
// (5.1: the client is in some Regions id and in no NotRegions id), ISPs the operator stable ids, Domains exact names or
// "*.x". Action is a file deny action: DenyDrop, DenyRefused, DenyTCP or
// DenyObserve ("allow, record only").
type RateRule struct {
	Name       string // the rule's name, for events; cut to 63 bytes in the file
	RuleID     uint32
	QPS        uint32
	Mode       uint8
	Action     uint8
	SrcKind    uint8
	Nets       []netip.Prefix
	Regions    []uint32
	NotRegions []uint32
	ISPs       []uint32
	Domains    []string
}

// SecRateLimits is the rule list of sec.snap, in the management order.
type SecRateLimits struct {
	Rules       []RateRule
	NetSeed     uint32
	NameSeed    uint32
	BucketSlots uint32 // 0 = RateDefaultBucketSlots
}

// CheckRateRule reports what is wrong with a rule, nil when it can be
// encoded.
func CheckRateRule(r *RateRule) error {
	switch {
	case r.RuleID == 0:
		return fmt.Errorf("rate rule: id 0")
	case r.QPS == 0 || r.QPS > 1000000:
		return fmt.Errorf("rate rule %d: qps %d not in [1,1000000]", r.RuleID, r.QPS)
	case r.Mode != RateModePerIP && r.Mode != RateModeTotal:
		return fmt.Errorf("rate rule %d: mode %d", r.RuleID, r.Mode)
	case r.Action != DenyDrop && r.Action != DenyRefused && r.Action != DenyTCP && r.Action != DenyObserve:
		return fmt.Errorf("rate rule %d: action %d", r.RuleID, r.Action)
	case r.SrcKind < RateSrcAny || r.SrcKind > RateSrcISP:
		return fmt.Errorf("rate rule %d: source kind %d", r.RuleID, r.SrcKind)
	case len(r.NotRegions) != 0 && r.SrcKind != RateSrcRegion:
		return fmt.Errorf("rate rule %d: excluded regions on source kind %d", r.RuleID, r.SrcKind)
	}
	for _, p := range r.Nets {
		if !p.IsValid() || p.Masked() != p {
			return fmt.Errorf("rate rule %d: network %v is not masked", r.RuleID, p)
		}
	}
	for _, d := range r.Domains {
		base, _, err := splitWildcard(d)
		if err != nil {
			return fmt.Errorf("rate rule %d: %v", r.RuleID, err)
		}
		if _, err := NameToWire(base); err != nil {
			return fmt.Errorf("rate rule %d: %v", r.RuleID, err)
		}
	}
	return nil
}

type rateNetKey struct {
	family uint8
	plen   uint8
	addr   [16]byte
}

// rateNetKeyOf is the masked, IPv4-mapped form of a prefix.
func rateNetKeyOf(p netip.Prefix) rateNetKey {
	k := rateNetKey{plen: uint8(p.Bits()), family: 6}
	a := p.Masked().Addr()
	if a.Is4() || a.Is4In6() {
		k.family = 4
		if a.Is4In6() && p.Bits() >= 96 {
			k.plen = uint8(p.Bits() - 96)
		}
		a = netip.AddrFrom4(a.Unmap().As4())
	}
	k.addr = a.As16()
	if k.family == 4 {
		k.addr = netip.AddrFrom4(a.As4()).As16()
		k.addr[10], k.addr[11] = 0xff, 0xff
	}
	return k
}

func rateNetHash(seed uint32, k rateNetKey) uint64 {
	var b [18]byte
	b[0], b[1] = k.family, k.plen
	copy(b[2:], k.addr[:])
	return fnv1a64(seed, b[:])
}

// encodeRateLimits returns the sections 10~16 of 05_sec.md 11.2 and the
// info record.
func encodeRateLimits(rl *SecRateLimits) (map[uint32][]byte, *SecRateInfo, error) {
	if len(rl.Rules) > RateMaxRules {
		return nil, nil, fmt.Errorf("%d rate rules, at most %d", len(rl.Rules), RateMaxRules)
	}
	var refs []uint32
	addRefs := func(list []uint32) (uint32, uint32) {
		off := uint32(len(refs))
		refs = append(refs, list...)
		return off, uint32(len(list))
	}
	var anyRules []uint32
	netRules := map[rateNetKey][]uint32{}
	var netOrder []rateNetKey
	type gk struct {
		kind uint8
		id   uint32
	}
	geoRules := map[gk][]uint32{}
	type nk struct {
		wire string
		wild bool
	}
	nameRules := map[nk][]uint32{}
	var nameOrder []nk
	add := func(list []uint32, i uint32) []uint32 {
		if len(list) > 0 && list[len(list)-1] == i {
			return list
		}
		return append(list, i)
	}

	recs := make([]SecRateRule, len(rl.Rules))
	ruleNames := make([]byte, len(rl.Rules)*SizeSecRateRuleName)
	seenID := make(map[uint32]bool, len(rl.Rules))
	for i := range rl.Rules {
		r := &rl.Rules[i]
		if err := CheckRateRule(r); err != nil {
			return nil, nil, err
		}
		if seenID[r.RuleID] {
			return nil, nil, fmt.Errorf("rate rule: stable id %d used twice", r.RuleID)
		}
		seenID[r.RuleID] = true
		idx := uint32(i)
		copy(ruleNames[i*SizeSecRateRuleName:], TruncUTF8(r.Name, EventNameMax))
		recs[i] = SecRateRule{RuleID: r.RuleID, QPS: r.QPS, Mode: r.Mode, Action: r.Action, SrcKind: r.SrcKind}
		if len(r.Domains) == 0 {
			recs[i].DomAny = 1
		}
		switch r.SrcKind {
		case RateSrcAny:
			anyRules = append(anyRules, idx)
		case RateSrcIP, RateSrcNet:
			for _, p := range r.Nets {
				k := rateNetKeyOf(p)
				if _, ok := netRules[k]; !ok {
					netOrder = append(netOrder, k)
				}
				netRules[k] = add(netRules[k], idx)
			}
		case RateSrcRegion:
			for _, id := range r.Regions {
				if id != 0 {
					geoRules[gk{RateGeoRegion, id}] = add(geoRules[gk{RateGeoRegion, id}], idx)
				}
			}
			for _, id := range r.NotRegions {
				if id != 0 {
					geoRules[gk{RateGeoRegionNot, id}] = add(geoRules[gk{RateGeoRegionNot, id}], idx)
				}
			}
		case RateSrcISP:
			for _, id := range r.ISPs {
				if id != 0 {
					geoRules[gk{RateGeoISP, id}] = add(geoRules[gk{RateGeoISP, id}], idx)
				}
			}
		}
		for _, d := range r.Domains {
			base, wild, _ := splitWildcard(d)
			w, _ := NameToWire(base)
			k := nk{string(w), wild}
			if _, ok := nameRules[k]; !ok {
				nameOrder = append(nameOrder, k)
			}
			nameRules[k] = add(nameRules[k], idx)
		}
	}

	info := &SecRateInfo{RuleCount: uint32(len(rl.Rules)), BucketSlots: rl.BucketSlots, NetSeed: rl.NetSeed,
		NameSeed: rl.NameSeed}
	info.AnyRefsOff, info.AnyRefsCount = addRefs(anyRules)

	// Networks: open addressing, load <= 50%.
	var nets []SecRateNet
	if len(netOrder) > 0 {
		info.NetSlots = slotsFor(len(netOrder))
		nets = make([]SecRateNet, info.NetSlots)
		for _, k := range netOrder {
			i := uint32(rateNetHash(rl.NetSeed, k)) & (info.NetSlots - 1)
			for nets[i].Family != 0 {
				i = (i + 1) & (info.NetSlots - 1)
			}
			e := SecRateNet{Family: k.family, PrefixLen: k.plen, Addr: k.addr}
			e.RefsOff, e.RefsCount = addRefs(netRules[k])
			nets[i] = e
			if k.family == 4 {
				info.V4Plens[k.plen/8] |= 1 << (k.plen % 8)
			} else {
				info.V6Plens[k.plen/8] |= 1 << (k.plen % 8)
			}
		}
	}

	// Regions and operators, sorted by (kind, id).
	gks := make([]gk, 0, len(geoRules))
	for k := range geoRules {
		gks = append(gks, k)
	}
	sort.Slice(gks, func(i, j int) bool {
		if gks[i].kind != gks[j].kind {
			return gks[i].kind < gks[j].kind
		}
		return gks[i].id < gks[j].id
	})
	geo := make([]SecRateGeo, len(gks))
	for i, k := range gks {
		geo[i] = SecRateGeo{Kind: k.kind, ID: k.id}
		geo[i].RefsOff, geo[i].RefsCount = addRefs(geoRules[k])
	}
	info.GeoCount = uint32(len(gks))

	// Names.
	var names []SecRateName
	var blob []byte
	if len(nameOrder) > 0 {
		info.NameSlots = slotsFor(len(nameOrder))
		names = make([]SecRateName, info.NameSlots)
		for _, k := range nameOrder {
			w := []byte(k.wire)
			h := fnv1a64(rl.NameSeed, w)
			i := uint32(h) & (info.NameSlots - 1)
			for names[i].NameLen != 0 {
				i = (i + 1) & (info.NameSlots - 1)
			}
			e := SecRateName{Hash: h, NameOff: uint32(len(blob)), NameLen: uint16(len(w))}
			if k.wild {
				e.Wild = 1
			}
			e.RefsOff, e.RefsCount = addRefs(nameRules[k])
			names[i] = e
			blob = append(blob, w...)
		}
	}
	info.RefCount = uint32(len(refs))

	enc := func(v any) []byte {
		var b bytes.Buffer
		binary.Write(&b, binary.LittleEndian, v)
		return b.Bytes()
	}
	return map[uint32][]byte{
		SecSectionRateInfo:      enc(info),
		SecSectionRateRules:     enc(recs),
		SecSectionRateNets:      enc(nets),
		SecSectionRateGeo:       enc(geo),
		SecSectionRateNames:     enc(names),
		SecSectionRateRefs:      enc(refs),
		SecSectionRateBlob:      blob,
		SecSectionRateRuleNames: ruleNames,
	}, info, nil
}

// addRateSections adds the optional sections 10~16 (05_sec.md 11.2); none
// when there are no rules, so a 2.0 reader and a 2.1 reader see the same
// file.
func addRateSections(b *Builder, rl *SecRateLimits) error {
	if rl == nil || len(rl.Rules) == 0 {
		return nil
	}
	secs, info, err := encodeRateLimits(rl)
	if err != nil {
		return err
	}
	b.AddSection(SecSectionRateInfo, 0, 0, 0, secs[SecSectionRateInfo])
	b.AddSection(SecSectionRateRules, 0, SizeSecRateRule, info.RuleCount, secs[SecSectionRateRules])
	b.AddSection(SecSectionRateNets, 0, SizeSecRateNet, info.NetSlots, secs[SecSectionRateNets])
	b.AddSection(SecSectionRateGeo, 0, SizeSecRateGeo, info.GeoCount, secs[SecSectionRateGeo])
	b.AddSection(SecSectionRateNames, 0, SizeSecRateName, info.NameSlots, secs[SecSectionRateNames])
	b.AddSection(SecSectionRateRefs, 0, 4, info.RefCount, secs[SecSectionRateRefs])
	b.AddSection(SecSectionRateBlob, 0, 0, 0, secs[SecSectionRateBlob])
	b.AddSection(SecSectionRateRuleNames, 0, SizeSecRateRuleName, info.RuleCount, secs[SecSectionRateRuleNames])
	return nil
}

// ---- reference implementation (tests and tools) ----

// RateQuery is what the rules look at.
type RateQuery struct {
	Addr    netip.Addr // packet source
	Regions [4]uint32  // geo.snap lookup of Addr (0 = unknown)
	ISP     uint32
	Name    string // query name, text, any case
}

// RateMatch returns the indexes of the rules q matches, in rule order
// (05_sec.md 11.3), computed straight from the rule list.
func RateMatch(rules []RateRule, q RateQuery) []int {
	name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	var out []int
	for i := range rules {
		r := &rules[i]
		src := false
		switch r.SrcKind {
		case RateSrcAny:
			src = true
		case RateSrcIP, RateSrcNet:
			for _, p := range r.Nets {
				if p.Contains(q.Addr) || (q.Addr.Is4In6() && p.Contains(q.Addr.Unmap())) {
					src = true
				}
			}
		case RateSrcRegion:
			// in some contained region and in no excluded one (5.1)
			for _, id := range r.Regions {
				for _, g := range q.Regions {
					if id != 0 && id == g {
						src = true
					}
				}
			}
			for _, id := range r.NotRegions {
				for _, g := range q.Regions {
					if id != 0 && id == g {
						src = false
					}
				}
			}
		case RateSrcISP:
			for _, id := range r.ISPs {
				if id != 0 && id == q.ISP {
					src = true
				}
			}
		}
		if !src {
			continue
		}
		dom := len(r.Domains) == 0
		for _, d := range r.Domains {
			d = strings.TrimSuffix(strings.ToLower(d), ".")
			if strings.HasPrefix(d, "*.") {
				if strings.HasSuffix(name, d[1:]) && len(name) > len(d)-1 {
					dom = true
				}
			} else if d == name {
				dom = true
			}
		}
		if dom {
			out = append(out, i)
		}
	}
	return out
}

// RateBucket is the reference token bucket of 05_sec.md 11.4: capacity and
// refill qps per second, in thousandths of a token; a new bucket is full.
type RateBucket struct {
	Tokens, LastMs, EvMs uint64
	Over                 uint32
	Used                 bool
}

// Take is clxg_rl_take on one bucket: within the limit (true), or over it
// with emit > 0 when an event is due.
func (b *RateBucket) Take(qps uint32, now uint64) (ok bool, emit uint32) {
	capa := uint64(qps) * 1000
	if !b.Used || now >= b.LastMs+1000 {
		// new, or idle for a second: the same thing, a full bucket with
		// nothing pending to report
		*b = RateBucket{Tokens: capa, LastMs: now, Used: true}
	} else if now > b.LastMs {
		add := (now - b.LastMs) * uint64(qps)
		b.Tokens = min(capa, b.Tokens+add)
		b.LastMs = now
	}
	b.Tokens = min(b.Tokens, capa)
	if b.Tokens >= 1000 {
		b.Tokens -= 1000
		return true, 0
	}
	b.Over++
	if b.EvMs == 0 || now >= b.EvMs+1000 {
		emit, b.Over, b.EvMs = b.Over, 0, now
	}
	return false, emit
}
