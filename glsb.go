package format

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"sort"
)

// glsb.snap (next/schema/01_glsb_snapshot.md). The on-disk records below
// mirror src/clxg_glsb.h; binary.Size equals the C sizeof (cross test).

const (
	GlsbSectionGlobal      uint32 = 1
	GlsbSectionStrings     uint32 = 2
	GlsbSectionBlob        uint32 = 3
	GlsbSectionNameIndex   uint32 = 4
	GlsbSectionNameTypes   uint32 = 5
	GlsbSectionDomains     uint32 = 6
	GlsbSectionDomainPools uint32 = 7
	GlsbSectionPools       uint32 = 8
	GlsbSectionMembers     uint32 = 9
	GlsbSectionOrder       uint32 = 10
	GlsbSectionSlotVecs    uint32 = 11
	GlsbSectionServices    uint32 = 12
	GlsbSectionRecords     uint32 = 13
	GlsbSectionTopoGroups  uint32 = 14
	GlsbSectionTopoRules   uint32 = 15
	GlsbSectionTopoConds   uint32 = 16
	GlsbSectionNets        uint32 = 17
	GlsbSectionIDs         uint32 = 18
	// 3.1 (11-23): optional, views with recursion scheduling (section 14).
	GlsbSectionViews uint32 = 19
	// 3.2 (11-25): optional topology index (section 10.4).
	GlsbSectionTopoIdxGroups uint32 = 20
	GlsbSectionTopoIdxKeys   uint32 = 21
	GlsbSectionTopoIdxRules  uint32 = 22
	GlsbSectionTopoRuleClass uint32 = 23
	GlsbSectionTopoDstUses   uint32 = 24
	GlsbSectionTopoDstBits   uint32 = 25
	// 4.2 (12-25): optional disabled-name index (52_not_glsb_reason_event.md);
	// a 4.1 reader ignores it.
	GlsbSectionDisabledNameIndex uint32 = 26
)

const (
	SizeGlsbGlobal     = 128
	SizeGlsbNameSlot   = 32
	SizeGlsbAlgset     = 40
	SizeGlsbDomain     = 144
	SizeGlsbDomainPool = 24
	SizeGlsbPool       = 72
	SizeGlsbMember     = 16
	SizeGlsbService    = 56
	SizeGlsbRecord     = 64
	SizeGlsbTopoGroup  = 24
	SizeGlsbTopoRule   = 40
	SizeGlsbTopoCond   = 16
	SizeGlsbNet        = 40
	SizeGlsbView       = 32

	SizeGlsbTopoIdxGroup = 64
	SizeGlsbTopoKey      = 32
	SizeGlsbTopoDstUse   = 8

	SizeGlsbDisabledName = 32
)

// GlsbNone marks "no row" and "no health slot" (01_glsb_snapshot.md 5, 7).
const GlsbNone uint32 = 0xFFFFFFFF

// glsb.snap format version. 2.0 (11-20): the domain's time strategy is a
// start and an end offset within the period (5.2) instead of day bitmaps.
// 3.0 (11-23): topology condition groups. 3.1 (11-23): optional VIEWS
// section (section 14); a 3.0 reader ignores it. 3.2 (11-25): optional
// topology index sections (10.4), address ranges gone from NETS.
// 4.0 (11-30): GLOBAL PreferEcs; before it scheduling always used ECS, so
// the same bytes schedule differently (00_common.md 8.2 rule 2).
const (
	GlsbFormatMajor uint16 = 4
	// 1 since 12-07: GLOBAL TrustEcsOnly at offset 49 (4.1); 0 reads as off.
	// 2 since 12-25: optional section 26 DISABLED_NAME_INDEX (4.2): names of
	// disabled GLSB domains for the not-scheduled event (type 10).
	GlsbFormatMinor uint16 = 2
)

// View recursion scheduling algorithms (01_glsb_snapshot.md 14).
const (
	GlsbViewAlgRR      uint16 = 1 // round robin
	GlsbViewAlgStatic  uint16 = 2 // static persistence
	GlsbViewAlgNearest uint16 = 3 // static nearest
)

// Time strategy modes and period lengths (01_glsb_snapshot.md 5.2).
const (
	GlsbTsOff     uint8 = 0
	GlsbTsMonthly uint8 = 1
	GlsbTsWeekly  uint8 = 2
	GlsbTsDaily   uint8 = 3
)

// GlsbTsPeriod is the length in seconds of a time strategy period, 0 for
// "off" and for an unknown mode.
func GlsbTsPeriod(mode uint8) uint32 {
	switch mode {
	case GlsbTsMonthly:
		return 31 * 86400
	case GlsbTsWeekly:
		return 7 * 86400
	case GlsbTsDaily:
		return 86400
	}
	return 0
}

func checkTimeStrategy(mode uint8, start, end uint32) error {
	if mode == GlsbTsOff {
		if start != 0 || end != 0 {
			return fmt.Errorf("time strategy off with offsets %d-%d", start, end)
		}
		return nil
	}
	n := GlsbTsPeriod(mode)
	if n == 0 {
		return nil // unknown mode: the plugin reads it as no strategy (section 1 item 4)
	}
	if start >= n || end >= n {
		return fmt.Errorf("time strategy mode %d offsets %d-%d, want < %d", mode, start, end, n)
	}
	return nil
}

// NoRow is the input-side "no row" for the int indexes below.
const NoRow = -1

// Scheduling modes, member kinds, condition kinds and algorithms
// (01_glsb_snapshot.md 5.1, 8.1, 10.2, 9).
const (
	GlsbModePool    uint16 = 1
	GlsbModeService uint16 = 2
	GlsbModeRecord  uint16 = 3

	GlsbMemberService uint8 = 1
	GlsbMemberRecord  uint8 = 2

	GlsbCondNet        uint16 = 1
	GlsbCondRegion     uint16 = 2
	GlsbCondISP        uint16 = 3
	GlsbCondISPRegion  uint16 = 4
	GlsbCondDataCenter uint16 = 5
	GlsbCondPool       uint16 = 6
	GlsbCondService    uint16 = 7

	GlsbAlgTopology        uint16 = 1
	GlsbAlgRR              uint16 = 2
	GlsbAlgWRR             uint16 = 3
	GlsbAlgGlobalAvailable uint16 = 4
	GlsbAlgRTT             uint16 = 5
	GlsbAlgLocalResolve    uint16 = 6
	GlsbAlgStatic          uint16 = 7
	GlsbAlgDrop            uint16 = 8
	GlsbAlgBusinessLoad    uint16 = 9
	GlsbAlgLinkLoad        uint16 = 10
	GlsbAlgBackupIP        uint16 = 11
	GlsbAlgNone            uint16 = 12
)

// ---- on-disk records ----

type GlsbGlobalRec struct {
	SmartEnable         uint8
	FallbackIgnoreProbe uint8
	EcsV4Max            uint8
	EcsV6Max            uint8
	NameHashSeed        uint32
	NameSlotCount       uint32
	_                   uint32
	SoaTTL              uint32
	SoaSerial           uint32
	SoaRefresh          uint32
	SoaRetry            uint32
	SoaExpire           uint32
	SoaMinimum          uint32
	HealthLayoutGen     uint64
	// PreferEcs (4.0, offset 48): scheduling uses the ECS address when the
	// query carries a valid one; false = packet source (05_sec.md 3.5).
	PreferEcs uint8
	// TrustEcsOnly (4.1, offset 49): 调度【只信任ECS来源】(requirement 02
	// 调度配置 6.2); false = an empty ECS_SOURCES list trusts every ECS.
	TrustEcsOnly uint8
	_            [78]byte
}

type GlsbNameSlotRec struct {
	Hash       uint64
	NameOff    uint32
	NameLen    uint16
	IsAlias    uint8
	_          uint8
	TypesOff   uint32
	TypesCount uint32
	NameID     uint32
	_          uint32
}

// GlsbDisabledNameRec mirrors struct glsb_disabled_name (4.2, section 26).
// The table is open addressing with the NAME_INDEX hash (FNV-1a 64 over the
// lower-case wire name, seed name_hash_seed); name_len == 0 is an empty slot.
type GlsbDisabledNameRec struct {
	Hash     uint64
	NameOff  uint32
	NameLen  uint16
	IsAlias  uint8
	_        uint8
	StableID uint32
	RRType   uint16
	_        uint16
	// The C struct's tail padding (u64 alignment): sizeof is 32.
	_ uint32
	_ uint32
}

type GlsbAlgsetRec struct {
	Primary      uint16
	Secondary    uint16
	Fallback     uint16
	BackupFamily uint8
	_            uint8
	TopoGroup    uint32
	_            uint32
	BackupIP     [16]byte
	_            uint32
	_            uint32
}

type GlsbDomainRec struct {
	StableID       uint32
	ConfigGen      uint32
	RRType         uint16
	SchedMode      uint16
	TTL            uint32
	FailRcodeSet   uint8
	FailRcode      uint8
	ReturnCount    uint8
	CacheEnable    uint8
	CacheV4Mask    uint8
	CacheV6Mask    uint8
	_              uint16
	CacheTTL       uint32
	TsMode         uint8
	_              uint8
	_              uint16
	TsStart        uint32
	TsEnd          uint32
	_              uint32
	NameText       Str
	NameOff        uint32
	NameLen        uint16
	_              uint16
	Alg            GlsbAlgsetRec
	MembersOff     uint32
	MembersCount   uint32
	OrderOff       uint32
	SlotsOff       uint32
	PoolAlg        uint16
	_              uint16
	PoolTopoGroup  uint32
	DpoolsOff      uint32
	DpoolsCount    uint32
	DpoolsOrderOff uint32
	FallbackDpool  uint32
	_              uint32
}

type GlsbDomainPoolRec struct {
	Pool     uint32
	Weight   uint32
	Seq      uint32
	SlotsOff uint32
	PoolSlot uint32
	_        uint32
}

type GlsbPoolRec struct {
	StableID     uint32
	RRType       uint16
	DynamicLoad  uint8
	_            uint8
	TTL          uint32
	MembersOff   uint32
	MembersCount uint32
	OrderOff     uint32
	NameText     Str
	Alg          GlsbAlgsetRec
}

type GlsbMemberRec struct {
	Kind   uint8
	_      uint8
	_      uint16
	Target uint32
	Weight uint32
	Seq    uint32
}

type GlsbServiceRec struct {
	StableID   uint32
	Family     uint8
	_          uint8
	_          uint16
	AnswerIP   [16]byte
	DataCenter uint32
	Region     [4]uint32
	ISP        uint32
	NameText   Str
}

type GlsbRecordRec struct {
	StableID   uint32
	RRType     uint16
	RdataLen   uint16
	RdataOff   uint32
	Family     uint8
	_          uint8
	_          uint16
	Addr       [16]byte
	DataCenter uint32
	Region     [4]uint32
	ISP        uint32
	Text       Str
}

type GlsbTopoGroupRec struct {
	StableID   uint32
	RulesOff   uint32
	RulesCount uint32
	_          uint32
	NameText   Str
}

type GlsbTopoRuleRec struct {
	StableID      uint32
	Weight        uint32
	Seq           uint32
	SrcOff        uint32
	SrcCount      uint16
	DstCount      uint16
	DstOff        uint32
	DstPoolsOff   uint32
	DstPoolsCount uint32
	NameText      Str
}

type GlsbTopoCondRec struct {
	Kind      uint16
	Negate    uint8
	Group     uint8
	ISP       uint32
	ValsOff   uint32
	ValsCount uint32
}

// GlsbNetRec is a network. 3.2: the address range fields are reserved
// (written as 0; the reader rejects a file with the old range flag set).
type GlsbNetRec struct {
	Family    uint8
	PrefixLen uint8
	Reserved0 uint8 // was is_range
	_         uint8
	Lo        [16]byte
	Reserved1 [16]byte // was the range end
	_         uint32
}

type GlsbViewRec struct {
	NameText    Str
	Alg         uint16
	ReturnCount uint8
	TsMode      uint8
	TsStart     uint32
	TsEnd       uint32
	_           [12]byte
}

// ---- input (what the agent compiles from its tables) ----

// GlsbSnapshot is the BuildGlsb input. Rows refer to each other by index
// into these slices; NoRow means none.
type GlsbSnapshot struct {
	Global     GlsbGlobal
	Domains    []GlsbDomain
	Pools      []GlsbPool
	Services   []GlsbService
	Records    []GlsbRecord
	TopoGroups []GlsbTopoGroup
	// Views are the views with recursion scheduling on (section 14),
	// in any order; BuildGlsb sorts them by name.
	Views []GlsbView
	// NameIDs maps GlsbNameKey of every domain name and alias to its
	// stable number (00_common.md 8.1), which keys the resolution cache.
	NameIDs map[string]uint32
	// DisabledDomains are the configured but disabled GLSB domains (4.2):
	// only their names (own name and aliases), record type and stable id
	// go into section 26 DISABLED_NAME_INDEX (52_not_glsb_reason_event.md).
	DisabledDomains []GlsbDisabledDomain
	// NoTopoIndex leaves the topology index (10.4) out of the file, so
	// the plugin scans the rules in order; tools and tests only.
	NoTopoIndex bool
	// TopoDstMaxWords caps the destination bitmap words of the whole file
	// (0 = the default, 32 MiB worth); tools and tests only.
	TopoDstMaxWords uint32
}

// GlsbNameKey is the NameIDs key of a domain name or alias: lower case,
// no trailing dot.
func GlsbNameKey(name string) (string, error) {
	w, err := NameToWire(name)
	if err != nil {
		return "", err
	}
	return n2t(w), nil
}

// GlsbNumberNames fills s.NameIDs with 1, 2, ... in input order, for tools
// and tests; the agent uses its stable numbers instead.
func GlsbNumberNames(s *GlsbSnapshot) {
	s.NameIDs = map[string]uint32{}
	for _, d := range s.Domains {
		for _, n := range append([]string{d.Name}, d.Aliases...) {
			if k, err := GlsbNameKey(n); err == nil && s.NameIDs[k] == 0 {
				s.NameIDs[k] = uint32(len(s.NameIDs) + 1)
			}
		}
	}
}

// GlsbDisabledDomain is one disabled GLSB domain for section 26 (4.2):
// the domain's own name and its aliases, its record type and stable id.
type GlsbDisabledDomain struct {
	StableID uint32
	RRType   uint16
	Name     string
	Aliases  []string
}

type GlsbGlobal struct {
	SmartEnable         bool
	FallbackIgnoreProbe bool
	EcsV4Max, EcsV6Max  uint8
	NameHashSeed        uint32
	SoaTTL, SoaSerial   uint32
	SoaRefresh          uint32
	SoaRetry            uint32
	SoaExpire           uint32
	SoaMinimum          uint32
	HealthLayoutGen     uint64
	// PreferEcs (4.0, 11-30): scheduling uses the ECS address when the query
	// carries a valid one (requirement 02 调度配置 6, 05_sec.md 3.5).
	PreferEcs bool
	// TrustEcsOnly (4.1, 12-07): 调度【只信任ECS来源】, see requirement 02 6.2.
	TrustEcsOnly bool
}

// GlsbAlgSet is the three-level algorithm of a domain or pool.
type GlsbAlgSet struct {
	Primary, Secondary, Fallback uint16
	Backup                       netip.Addr // invalid = no backup IP
	TopoGroup                    int        // TopoGroups index or NoRow
}

// GlsbMember is one member of a domain (service or record mode) or a pool.
// Slot is the health table slot; only used for domain members.
type GlsbMember struct {
	Kind   uint8
	Target int // Services or Records index
	Weight uint32
	Seq    uint32
	Slot   uint32
}

type GlsbDomain struct {
	StableID    uint32
	ConfigGen   uint32
	Name        string
	Aliases     []string
	RRType      uint16
	Mode        uint16
	TTL         uint32
	FailRcodeOn bool
	FailRcode   uint8
	ReturnCount uint8
	CacheEnable bool
	CacheV4Mask uint8
	CacheV6Mask uint8
	CacheTTL    uint32
	// Time strategy (01_glsb_snapshot.md 5.2): TsMode 0 off, 1 monthly,
	// 2 weekly, 3 daily; TsStart/TsEnd are inclusive offsets in seconds
	// within the period: (D-1)*86400+s, (W-1)*86400+s (Monday 1) or s.
	// TsStart > TsEnd wraps past the end of the period.
	TsMode  uint8
	TsStart uint32
	TsEnd   uint32

	Alg     GlsbAlgSet
	Members []GlsbMember

	PoolAlg       uint16
	PoolTopoGroup int // TopoGroups index or NoRow
	Pools         []GlsbDomainPool
	FallbackPool  int // index into Pools above, or NoRow
}

// GlsbView is the recursion scheduling of one view (01_glsb_snapshot.md
// 14): named's view name, algorithm, return count 1..10 and a time
// strategy as a domain's.
type GlsbView struct {
	Name        string
	Alg         uint16
	ReturnCount uint8
	TsMode      uint8
	TsStart     uint32
	TsEnd       uint32
}

// GlsbDomainPool is a pool referenced by a pool-mode domain. Slots has one
// health slot per pool member, in the order of the pool's Members slice.
type GlsbDomainPool struct {
	Pool     int // Pools index
	Weight   uint32
	Seq      uint32
	Slots    []uint32
	PoolSlot uint32
}

type GlsbPool struct {
	StableID    uint32
	Name        string
	RRType      uint16
	DynamicLoad bool
	TTL         uint32
	Alg         GlsbAlgSet
	Members     []GlsbMember
}

type GlsbService struct {
	StableID   uint32
	Name       string
	Addr       netip.Addr // answer address (NAT first, D4)
	DataCenter uint32
	Region     [4]uint32
	ISP        uint32
}

type GlsbRecord struct {
	StableID   uint32
	RRType     uint16
	Rdata      []byte
	Addr       netip.Addr // A/AAAA only
	DataCenter uint32
	Region     [4]uint32
	ISP        uint32
	Text       string
}

type GlsbTopoGroup struct {
	StableID uint32
	Name     string
	Rules    []GlsbTopoRule
}

type GlsbTopoRule struct {
	StableID uint32
	Weight   uint32
	Seq      uint32
	Name     string
	Src, Dst []GlsbCond
	DstPools []uint32 // pool stable ids meeting Dst (agent computes, 10.3)
}

// GlsbCond is one condition of a rule side. Conditions of one topology area
// share a Group: a group is met when any plain condition of it holds and no
// negated one does, a side when any of its groups is (10.2). Groups must be
// ascending within a side; everything else uses group 0.
type GlsbCond struct {
	Kind   uint16
	Negate bool
	Group  uint8
	ISP    uint32
	Nets   []GlsbNet // kind GlsbCondNet
	IDs    []uint32  // other kinds
}

// GlsbNet is a network; a single address is a /32 or /128. Address
// ranges were removed with ip_range (user 11-19, format 3.2).
type GlsbNet struct {
	Prefix netip.Prefix
}

// ---- encoder ----

func b2u(b bool) uint8 {
	if b {
		return 1
	}
	return 0
}

// ip16 stores an address as 16 bytes, IPv4 as ::ffff:a.b.c.d (00_common.md 3.8).
func ip16(a netip.Addr) (uint8, [16]byte) {
	if !a.IsValid() {
		return 0, [16]byte{}
	}
	if a.Is4() || a.Is4In6() {
		return 4, a.Unmap().As16()
	}
	return 6, a.As16()
}

type glsbEnc struct {
	s      *GlsbSnapshot
	strs   *pool
	blob   *pool
	member []GlsbMemberRec
	order  []uint16
	slots  []uint32
	ids    []uint32
	nets   []GlsbNetRec
	conds  []GlsbTopoCondRec
	perm   [][]int // per pool: MEMBERS position -> input index
}

// putMembers stores a member list sorted by Seq and its ORDER (weight
// descending, then Seq ascending; 8.3). perm maps positions to input indexes.
func (e *glsbEnc) putMembers(ms []GlsbMember) (off, orderOff uint32, perm []int, err error) {
	if len(ms) > 65535 {
		return 0, 0, nil, fmt.Errorf("%d members, at most 65535", len(ms))
	}
	perm = make([]int, len(ms))
	for i := range perm {
		perm[i] = i
	}
	sort.SliceStable(perm, func(a, b int) bool { return ms[perm[a]].Seq < ms[perm[b]].Seq })
	off = uint32(len(e.member))
	for _, i := range perm {
		m := ms[i]
		switch {
		case m.Kind == GlsbMemberService && m.Target >= 0 && m.Target < len(e.s.Services):
		case m.Kind == GlsbMemberRecord && m.Target >= 0 && m.Target < len(e.s.Records):
		default:
			return 0, 0, nil, fmt.Errorf("member kind %d target %d out of range", m.Kind, m.Target)
		}
		e.member = append(e.member, GlsbMemberRec{Kind: m.Kind, Target: uint32(m.Target), Weight: m.Weight, Seq: m.Seq})
	}
	orderOff = e.putOrder(len(ms), func(a, b int) bool {
		ma, mb := ms[perm[a]], ms[perm[b]]
		if ma.Weight != mb.Weight {
			return ma.Weight > mb.Weight
		}
		return ma.Seq < mb.Seq
	})
	return off, orderOff, perm, nil
}

// putOrder appends the permutation of 0..n-1 sorted by less (stable).
func (e *glsbEnc) putOrder(n int, less func(a, b int) bool) uint32 {
	idx := make([]int, n)
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return less(idx[a], idx[b]) })
	off := uint32(len(e.order))
	for _, i := range idx {
		e.order = append(e.order, uint16(i))
	}
	return off
}

func (e *glsbEnc) algset(a GlsbAlgSet) (GlsbAlgsetRec, error) {
	r := GlsbAlgsetRec{Primary: a.Primary, Secondary: a.Secondary, Fallback: a.Fallback, TopoGroup: GlsbNone}
	if a.TopoGroup != NoRow {
		if a.TopoGroup < 0 || a.TopoGroup >= len(e.s.TopoGroups) {
			return r, fmt.Errorf("topology group %d out of range", a.TopoGroup)
		}
		r.TopoGroup = uint32(a.TopoGroup)
	}
	r.BackupFamily, r.BackupIP = ip16(a.Backup)
	return r, nil
}

func (e *glsbEnc) putConds(cs []GlsbCond) (uint32, uint16, error) {
	if len(cs) > 65535 {
		return 0, 0, fmt.Errorf("%d conditions", len(cs))
	}
	off := uint32(len(e.conds))
	for i, c := range cs {
		if i > 0 && c.Group < cs[i-1].Group {
			return 0, 0, fmt.Errorf("condition groups not ascending")
		}
		rec := GlsbTopoCondRec{Kind: c.Kind, Negate: b2u(c.Negate), Group: c.Group, ISP: c.ISP}
		if c.Kind == GlsbCondNet {
			rec.ValsOff, rec.ValsCount = uint32(len(e.nets)), uint32(len(c.Nets))
			for _, n := range c.Nets {
				nr, err := netRec(n)
				if err != nil {
					return 0, 0, err
				}
				e.nets = append(e.nets, nr)
			}
		} else {
			rec.ValsOff, rec.ValsCount = uint32(len(e.ids)), uint32(len(c.IDs))
			e.ids = append(e.ids, c.IDs...)
		}
		e.conds = append(e.conds, rec)
	}
	return off, uint16(len(cs)), nil
}

func netRec(n GlsbNet) (GlsbNetRec, error) {
	var r GlsbNetRec
	if !n.Prefix.IsValid() {
		return r, fmt.Errorf("network not set")
	}
	p := n.Prefix.Masked()
	r.Family, r.Lo = ip16(p.Addr())
	bits := p.Bits()
	if r.Family == 4 && p.Addr().Is4In6() {
		bits -= 96
	}
	if bits < 0 {
		return r, fmt.Errorf("network %s", n.Prefix)
	}
	r.PrefixLen = uint8(bits)
	return r, nil
}

// checkDomain reports why a domain cannot go into the snapshot; such a
// domain is left out and its queries go to named (section 9).
func (e *glsbEnc) checkDomain(d *GlsbDomain) error {
	if d.ReturnCount < 1 || d.ReturnCount > 20 {
		return fmt.Errorf("return count %d, want 1..20", d.ReturnCount)
	}
	if err := checkTimeStrategy(d.TsMode, d.TsStart, d.TsEnd); err != nil {
		return err
	}
	if d.PoolTopoGroup != NoRow && (d.PoolTopoGroup < 0 || d.PoolTopoGroup >= len(e.s.TopoGroups)) {
		return fmt.Errorf("pool topology group %d out of range", d.PoolTopoGroup)
	}
	if d.Alg.TopoGroup != NoRow && (d.Alg.TopoGroup < 0 || d.Alg.TopoGroup >= len(e.s.TopoGroups)) {
		return fmt.Errorf("topology group %d out of range", d.Alg.TopoGroup)
	}
	if d.FallbackPool != NoRow && (d.FallbackPool < 0 || d.FallbackPool >= len(d.Pools)) {
		return fmt.Errorf("fallback pool %d out of range", d.FallbackPool)
	}
	if len(d.Members) > 65535 || len(d.Pools) > 65535 {
		return fmt.Errorf("too many members or pools")
	}
	for _, m := range d.Members {
		if (m.Kind == GlsbMemberService && (m.Target < 0 || m.Target >= len(e.s.Services))) ||
			(m.Kind == GlsbMemberRecord && (m.Target < 0 || m.Target >= len(e.s.Records))) ||
			(m.Kind != GlsbMemberService && m.Kind != GlsbMemberRecord) {
			return fmt.Errorf("member kind %d target %d out of range", m.Kind, m.Target)
		}
	}
	for _, dp := range d.Pools {
		if dp.Pool < 0 || dp.Pool >= len(e.s.Pools) {
			return fmt.Errorf("pool %d out of range", dp.Pool)
		}
		if len(dp.Slots) != len(e.s.Pools[dp.Pool].Members) {
			return fmt.Errorf("pool %d: %d slots for %d members", dp.Pool, len(dp.Slots), len(e.s.Pools[dp.Pool].Members))
		}
	}
	return nil
}

// checkGlsbStableIDs checks the stable numbers of the objects in a snapshot
// (00_common.md 8.1): every domain, pool, service, record, topology group
// and topology rule has a non-zero number, no two objects of one kind share
// one, and a topology data center condition carries a non-zero data center
// number. Disabled domains with number 0 keep their own handling in the
// disabled name index (warned and left out there).
func checkGlsbStableIDs(s *GlsbSnapshot) error {
	seen := map[string]map[uint32]bool{}
	check := func(key, kind, name string, id uint32) error {
		if id == 0 {
			return fmt.Errorf("%s %q: stable id is 0", kind, name)
		}
		m := seen[key]
		if m == nil {
			m = map[uint32]bool{}
			seen[key] = m
		}
		if m[id] {
			return fmt.Errorf("%s %q: stable id %d used twice", kind, name, id)
		}
		m[id] = true
		return nil
	}
	for _, d := range s.Domains {
		if err := check("domain", "domain", d.Name, d.StableID); err != nil {
			return err
		}
	}
	for _, d := range s.DisabledDomains {
		if d.StableID == 0 {
			continue
		}
		if err := check("domain", "disabled domain", d.Name, d.StableID); err != nil {
			return err
		}
	}
	for _, v := range s.Services {
		if err := check("service", "service", v.Name, v.StableID); err != nil {
			return err
		}
	}
	for _, v := range s.Records {
		if err := check("record", "record", v.Text, v.StableID); err != nil {
			return err
		}
	}
	for _, v := range s.Pools {
		if err := check("pool", "pool", v.Name, v.StableID); err != nil {
			return err
		}
	}
	for _, g := range s.TopoGroups {
		if err := check("topology_group", "topology group", g.Name, g.StableID); err != nil {
			return err
		}
	}
	for _, g := range s.TopoGroups {
		for _, r := range g.Rules {
			if err := check("topology_rule", "topology rule", r.Name, r.StableID); err != nil {
				return err
			}
			for _, c := range r.Src {
				if c.Kind == GlsbCondDataCenter && hasZeroID(c.IDs) {
					return fmt.Errorf("topology rule %q: data center stable id is 0", r.Name)
				}
			}
			for _, c := range r.Dst {
				if c.Kind == GlsbCondDataCenter && hasZeroID(c.IDs) {
					return fmt.Errorf("topology rule %q: data center stable id is 0", r.Name)
				}
			}
		}
	}
	return nil
}

func hasZeroID(ids []uint32) bool {
	for _, id := range ids {
		if id == 0 {
			return true
		}
	}
	return false
}

type glsbName struct {
	wire    []byte
	id      uint32
	rows    []int // input domain indexes
	primary bool  // the domain's own name for at least one of rows
}

// BuildGlsb assembles glsb.snap. Domains that cannot be encoded (bad name,
// a name without a stable number or with one another name has, two
// domains with the same name and type, a CNAME sharing its name, bad
// references) are left out and reported as warnings; problems in pools,
// services, records or topology make the build fail, since domains refer to
// them by index and a partial table would be wrong. A missing or repeated
// stable number in any kind is an error.
func BuildGlsb(s *GlsbSnapshot, version uint64, producer string, geoVersion uint64) ([]byte, []string, error) {
	if err := checkGlsbStableIDs(s); err != nil {
		return nil, nil, err
	}
	var warn []string
	e := &glsbEnc{s: s, strs: newPool(true), blob: newPool(false)}

	// Services and records: rows = input indexes.
	svcs := make([]GlsbServiceRec, len(s.Services))
	for i, v := range s.Services {
		fam, ip := ip16(v.Addr)
		if fam == 0 {
			return nil, warn, fmt.Errorf("service %d: no answer address", v.StableID)
		}
		svcs[i] = GlsbServiceRec{StableID: v.StableID, Family: fam, AnswerIP: ip, DataCenter: v.DataCenter,
			Region: v.Region, ISP: v.ISP, NameText: e.strs.str(v.Name)}
	}
	recs := make([]GlsbRecordRec, len(s.Records))
	for i, v := range s.Records {
		if len(v.Rdata) > 65535 {
			return nil, warn, fmt.Errorf("record %d: rdata too long", v.StableID)
		}
		fam, addr := ip16(v.Addr)
		r := GlsbRecordRec{StableID: v.StableID, RRType: v.RRType, RdataLen: uint16(len(v.Rdata)), Family: fam,
			Addr: addr, DataCenter: v.DataCenter, Region: v.Region, ISP: v.ISP, Text: e.strs.str(v.Text)}
		if len(v.Rdata) > 0 {
			r.RdataOff = e.blob.add(v.Rdata, false)
		}
		recs[i] = r
	}

	// Topology: groups = input indexes, rules contiguous per group, sorted
	// by weight descending, then Seq ascending.
	groups := make([]GlsbTopoGroupRec, len(s.TopoGroups))
	var rules []GlsbTopoRuleRec
	for i, g := range s.TopoGroups {
		rs := append([]GlsbTopoRule(nil), g.Rules...)
		sort.SliceStable(rs, func(a, b int) bool {
			if rs[a].Weight != rs[b].Weight {
				return rs[a].Weight > rs[b].Weight
			}
			return rs[a].Seq < rs[b].Seq
		})
		groups[i] = GlsbTopoGroupRec{StableID: g.StableID, RulesOff: uint32(len(rules)), RulesCount: uint32(len(rs)),
			NameText: e.strs.str(g.Name)}
		for _, r := range rs {
			rec := GlsbTopoRuleRec{StableID: r.StableID, Weight: r.Weight, Seq: r.Seq, NameText: e.strs.str(r.Name)}
			var err error
			if rec.SrcOff, rec.SrcCount, err = e.putConds(r.Src); err != nil {
				return nil, warn, fmt.Errorf("topology rule %d: %w", r.StableID, err)
			}
			if rec.DstOff, rec.DstCount, err = e.putConds(r.Dst); err != nil {
				return nil, warn, fmt.Errorf("topology rule %d: %w", r.StableID, err)
			}
			dp := append([]uint32(nil), r.DstPools...)
			sort.Slice(dp, func(a, b int) bool { return dp[a] < dp[b] })
			rec.DstPoolsOff = uint32(len(e.ids))
			for k, id := range dp {
				if k == 0 || id != dp[k-1] {
					e.ids = append(e.ids, id)
				}
			}
			rec.DstPoolsCount = uint32(len(e.ids)) - rec.DstPoolsOff
			rules = append(rules, rec)
		}
	}

	// Pools: rows = input indexes.
	pools := make([]GlsbPoolRec, len(s.Pools))
	e.perm = make([][]int, len(s.Pools))
	for i, p := range s.Pools {
		alg, err := e.algset(p.Alg)
		if err != nil {
			return nil, warn, fmt.Errorf("pool %d: %w", p.StableID, err)
		}
		off, ord, perm, err := e.putMembers(p.Members)
		if err != nil {
			return nil, warn, fmt.Errorf("pool %d: %w", p.StableID, err)
		}
		e.perm[i] = perm
		pools[i] = GlsbPoolRec{StableID: p.StableID, RRType: p.RRType, DynamicLoad: b2u(p.DynamicLoad), TTL: p.TTL,
			MembersOff: off, MembersCount: uint32(len(p.Members)), OrderOff: ord, NameText: e.strs.str(p.Name), Alg: alg}
	}

	// Names: decide which domains go in before encoding any of them.
	names := map[string]*glsbName{}
	nameOfID := map[uint32]string{} // wire name of each stable number in use
	var nameOrder []string
	keep := make([]bool, len(s.Domains))
	for i := range s.Domains {
		d := &s.Domains[i]
		if err := e.checkDomain(d); err != nil {
			warn = append(warn, fmt.Sprintf("domain %d %s: %v, left out", d.StableID, d.Name, err))
			continue
		}
		type key struct {
			wire    string
			id      uint32
			primary bool
		}
		var keys []key
		seen := map[string]bool{}
		bad := ""
		for k, n := range append([]string{d.Name}, d.Aliases...) {
			w, err := NameToWire(n)
			if err != nil {
				bad = err.Error()
				break
			}
			if seen[string(w)] {
				continue
			}
			seen[string(w)] = true
			id := s.NameIDs[n2t(w)]
			if id == 0 {
				bad = fmt.Sprintf("name %s has no stable number", n2t(w))
				break
			}
			o, ok := nameOfID[id]
			for _, k := range keys {
				if k.id == id {
					o, ok = k.wire, true
				}
			}
			if ok && o != string(w) {
				bad = fmt.Sprintf("name %s has stable number %d of name %s", n2t(w), id, n2t([]byte(o)))
				break
			}
			keys = append(keys, key{string(w), id, k == 0})
		}
		if bad == "" {
			for _, k := range keys {
				if ent := names[k.wire]; ent != nil {
					for _, r := range ent.rows {
						o := &s.Domains[r]
						if o.RRType == d.RRType || o.RRType == 5 || d.RRType == 5 {
							bad = fmt.Sprintf("name %s already used by domain %d (type %d)", n2t([]byte(k.wire)), o.StableID, o.RRType)
						}
					}
				}
			}
		}
		if bad != "" {
			warn = append(warn, fmt.Sprintf("domain %d %s: %s, left out", d.StableID, d.Name, bad))
			continue
		}
		keep[i] = true
		for _, k := range keys {
			ent := names[k.wire]
			if ent == nil {
				ent = &glsbName{wire: []byte(k.wire), id: k.id}
				names[k.wire] = ent
				nameOfID[k.id] = k.wire
				nameOrder = append(nameOrder, k.wire)
			}
			ent.rows = append(ent.rows, i)
			ent.primary = ent.primary || k.primary
		}
	}

	// Domains.
	rowOf := make([]uint32, len(s.Domains))
	var doms []GlsbDomainRec
	var dpools []GlsbDomainPoolRec
	for i := range s.Domains {
		if !keep[i] {
			continue
		}
		d := &s.Domains[i]
		rowOf[i] = uint32(len(doms))
		w, _ := NameToWire(d.Name)
		alg, err := e.algset(d.Alg)
		if err != nil {
			return nil, warn, err
		}
		rec := GlsbDomainRec{StableID: d.StableID, ConfigGen: d.ConfigGen, RRType: d.RRType, SchedMode: d.Mode, TTL: d.TTL,
			FailRcodeSet: b2u(d.FailRcodeOn), FailRcode: d.FailRcode, ReturnCount: d.ReturnCount,
			CacheEnable: b2u(d.CacheEnable), CacheV4Mask: d.CacheV4Mask, CacheV6Mask: d.CacheV6Mask, CacheTTL: d.CacheTTL,
			TsMode: d.TsMode, TsStart: d.TsStart, TsEnd: d.TsEnd,
			NameText: e.strs.str(n2t(w)), NameOff: e.blob.add(w, false), NameLen: uint16(len(w)), Alg: alg,
			PoolAlg: d.PoolAlg, PoolTopoGroup: GlsbNone, FallbackDpool: GlsbNone}
		if d.PoolTopoGroup != NoRow {
			rec.PoolTopoGroup = uint32(d.PoolTopoGroup)
		}
		var perm []int
		if rec.MembersOff, rec.OrderOff, perm, err = e.putMembers(d.Members); err != nil {
			return nil, warn, err
		}
		rec.MembersCount = uint32(len(d.Members))
		rec.SlotsOff = uint32(len(e.slots))
		for _, k := range perm {
			e.slots = append(e.slots, d.Members[k].Slot)
		}

		// Referenced pools, sorted by Seq; ORDER by weight, then Seq.
		dperm := make([]int, len(d.Pools))
		for k := range dperm {
			dperm[k] = k
		}
		sort.SliceStable(dperm, func(a, b int) bool { return d.Pools[dperm[a]].Seq < d.Pools[dperm[b]].Seq })
		rec.DpoolsOff, rec.DpoolsCount = uint32(len(dpools)), uint32(len(d.Pools))
		for pos, k := range dperm {
			dp := d.Pools[k]
			r := GlsbDomainPoolRec{Pool: uint32(dp.Pool), Weight: dp.Weight, Seq: dp.Seq, SlotsOff: uint32(len(e.slots)), PoolSlot: dp.PoolSlot}
			for _, mi := range e.perm[dp.Pool] {
				e.slots = append(e.slots, dp.Slots[mi])
			}
			dpools = append(dpools, r)
			if k == d.FallbackPool {
				rec.FallbackDpool = uint32(pos)
			}
		}
		rec.DpoolsOrderOff = e.putOrder(len(d.Pools), func(a, b int) bool {
			pa, pb := d.Pools[dperm[a]], d.Pools[dperm[b]]
			if pa.Weight != pb.Weight {
				return pa.Weight > pb.Weight
			}
			return pa.Seq < pb.Seq
		})
		doms = append(doms, rec)
	}

	// Name index and NAME_TYPES.
	slots := slotsFor(len(nameOrder))
	tab := make([]GlsbNameSlotRec, slots)
	var types []uint32
	for _, k := range nameOrder {
		ent := names[k]
		h := fnv1a64(s.Global.NameHashSeed, ent.wire)
		i := uint32(h) & (slots - 1)
		for tab[i].NameLen != 0 {
			i = (i + 1) & (slots - 1)
		}
		tab[i] = GlsbNameSlotRec{Hash: h, NameOff: e.blob.add(ent.wire, false), NameLen: uint16(len(ent.wire)),
			IsAlias: b2u(!ent.primary), TypesOff: uint32(len(types)), TypesCount: uint32(len(ent.rows)), NameID: ent.id}
		for _, r := range ent.rows {
			types = append(types, rowOf[r])
		}
	}

	// Views (section 14): sorted by name in byte order; a bad view or a
	// second view with the same name is left out with a warning.
	vs := append([]GlsbView(nil), s.Views...)
	sort.SliceStable(vs, func(a, b int) bool { return vs[a].Name < vs[b].Name })
	var views []GlsbViewRec
	prevName := ""
	for _, v := range vs {
		switch {
		case v.Name == "" || len(v.Name) > 255:
			warn = append(warn, fmt.Sprintf("view %q: bad name, left out", v.Name))
			continue
		case v.Alg != GlsbViewAlgRR && v.Alg != GlsbViewAlgStatic && v.Alg != GlsbViewAlgNearest:
			warn = append(warn, fmt.Sprintf("view %q: algorithm %d unknown, left out", v.Name, v.Alg))
			continue
		case v.ReturnCount < 1 || v.ReturnCount > 20:
			warn = append(warn, fmt.Sprintf("view %q: return count %d, want 1..20, left out", v.Name, v.ReturnCount))
			continue
		}
		if err := checkTimeStrategy(v.TsMode, v.TsStart, v.TsEnd); err != nil {
			warn = append(warn, fmt.Sprintf("view %q: %v, left out", v.Name, err))
			continue
		}
		if v.Name == prevName {
			warn = append(warn, fmt.Sprintf("view %q: twice, the second left out", v.Name))
			continue
		}
		prevName = v.Name
		views = append(views, GlsbViewRec{NameText: e.strs.str(v.Name), Alg: v.Alg, ReturnCount: v.ReturnCount,
			TsMode: v.TsMode, TsStart: v.TsStart, TsEnd: v.TsEnd})
	}

	// Disabled names (section 26, 4.2): one entry per name and record type,
	// own names and aliases; a bad name, a missing stable id or a conflict
	// with an enabled or earlier disabled name of the same type (or a
	// CNAME) leaves that disabled domain out with a warning.
	type disabledEnt struct {
		wire   []byte
		alias  bool
		id     uint32
		rrtype uint16
	}
	var dents []disabledEnt
	for _, dd := range s.DisabledDomains {
		bad := ""
		if dd.StableID == 0 {
			bad = "stable id 0"
		}
		if bad == "" && dd.RRType == 0 {
			bad = "record type 0"
		}
		var keys []disabledEnt
		seen := map[string]bool{}
		for k, n := range append([]string{dd.Name}, dd.Aliases...) {
			if bad != "" {
				break
			}
			w, err := NameToWire(n)
			if err != nil {
				bad = err.Error()
				break
			}
			if seen[string(w)] {
				continue
			}
			seen[string(w)] = true
			for _, o := range dents {
				if string(o.wire) == string(w) && (o.rrtype == dd.RRType || o.rrtype == 5 || dd.RRType == 5) {
					bad = fmt.Sprintf("name %s already used by disabled domain %d (type %d)", n2t(w), o.id, o.rrtype)
				}
			}
			if ent := names[string(w)]; ent != nil {
				for _, r := range ent.rows {
					o := &s.Domains[r]
					if o.RRType == dd.RRType || o.RRType == 5 || dd.RRType == 5 {
						bad = fmt.Sprintf("name %s already used by enabled domain %d (type %d)", n2t(w), o.StableID, o.RRType)
					}
				}
			}
			if bad != "" {
				break
			}
			keys = append(keys, disabledEnt{wire: w, alias: k != 0, id: dd.StableID, rrtype: dd.RRType})
		}
		if bad != "" {
			warn = append(warn, fmt.Sprintf("disabled domain %d %s: %s, left out", dd.StableID, dd.Name, bad))
			continue
		}
		dents = append(dents, keys...)
	}
	var dtab []GlsbDisabledNameRec
	if len(dents) > 0 {
		dslots := slotsFor(len(dents))
		dtab = make([]GlsbDisabledNameRec, dslots)
		for _, ent := range dents {
			h := fnv1a64(s.Global.NameHashSeed, ent.wire)
			i := uint32(h) & (dslots - 1)
			for dtab[i].NameLen != 0 {
				i = (i + 1) & (dslots - 1)
			}
			dtab[i] = GlsbDisabledNameRec{Hash: h, NameOff: e.blob.add(ent.wire, false), NameLen: uint16(len(ent.wire)),
				IsAlias: b2u(ent.alias), StableID: ent.id, RRType: ent.rrtype}
		}
	}

	g := s.Global
	global := GlsbGlobalRec{SmartEnable: b2u(g.SmartEnable), FallbackIgnoreProbe: b2u(g.FallbackIgnoreProbe),
		EcsV4Max: g.EcsV4Max, EcsV6Max: g.EcsV6Max, NameHashSeed: g.NameHashSeed, NameSlotCount: slots,
		SoaTTL: g.SoaTTL, SoaSerial: g.SoaSerial, SoaRefresh: g.SoaRefresh, SoaRetry: g.SoaRetry,
		SoaExpire: g.SoaExpire, SoaMinimum: g.SoaMinimum, HealthLayoutGen: g.HealthLayoutGen,
		PreferEcs: b2u(g.PreferEcs), TrustEcsOnly: b2u(g.TrustEcsOnly)}

	b := New(FileGlsbSnapshot, GlsbFormatMajor, GlsbFormatMinor, version, producer)
	if geoVersion != 0 {
		b.Dep(FileGeo, geoVersion)
	}
	// Sections are encoded straight into the file buffer (Builder fill): no
	// intermediate slice and no second copy.
	addFill := func(id, flags, stride, count uint32, v any) {
		b.AddSectionFill(id, flags, stride, count, binary.Size(v), func(dst []byte) error {
			return binary.Write(bytes.NewBuffer(dst[:0]), binary.LittleEndian, v)
		})
	}
	addFill(GlsbSectionGlobal, SectionRequired, 0, 0, &global)
	b.AddScalar(GlsbSectionStrings, e.strs.buf)
	b.AddScalar(GlsbSectionBlob, e.blob.buf)
	arr := func(id uint32, stride int, n int, v any) {
		addFill(id, SectionRequired, uint32(stride), uint32(n), v)
	}
	arr(GlsbSectionNameIndex, SizeGlsbNameSlot, len(tab), tab)
	arr(GlsbSectionNameTypes, 4, len(types), types)
	arr(GlsbSectionDomains, SizeGlsbDomain, len(doms), doms)
	arr(GlsbSectionDomainPools, SizeGlsbDomainPool, len(dpools), dpools)
	arr(GlsbSectionPools, SizeGlsbPool, len(pools), pools)
	arr(GlsbSectionMembers, SizeGlsbMember, len(e.member), e.member)
	arr(GlsbSectionOrder, 2, len(e.order), e.order)
	arr(GlsbSectionSlotVecs, 4, len(e.slots), e.slots)
	arr(GlsbSectionServices, SizeGlsbService, len(svcs), svcs)
	arr(GlsbSectionRecords, SizeGlsbRecord, len(recs), recs)
	arr(GlsbSectionTopoGroups, SizeGlsbTopoGroup, len(groups), groups)
	arr(GlsbSectionTopoRules, SizeGlsbTopoRule, len(rules), rules)
	arr(GlsbSectionTopoConds, SizeGlsbTopoCond, len(e.conds), e.conds)
	arr(GlsbSectionNets, SizeGlsbNet, len(e.nets), e.nets)
	arr(GlsbSectionIDs, 4, len(e.ids), e.ids)
	addFill(GlsbSectionViews, 0, SizeGlsbView, uint32(len(views)), views)
	if !s.NoTopoIndex && len(groups) > 0 {
		ti := buildTopoIndex(s.Global.NameHashSeed, groups, rules, e, doms, pools, svcs, recs, s.TopoDstMaxWords)
		addFill(GlsbSectionTopoIdxGroups, 0, SizeGlsbTopoIdxGroup, uint32(len(ti.groups)), ti.groups)
		addFill(GlsbSectionTopoIdxKeys, 0, SizeGlsbTopoKey, uint32(len(ti.keys)), ti.keys)
		addFill(GlsbSectionTopoIdxRules, 0, 4, uint32(len(ti.rules)), ti.rules)
		addFill(GlsbSectionTopoRuleClass, 0, 4, uint32(len(ti.class)), ti.class)
		addFill(GlsbSectionTopoDstUses, 0, SizeGlsbTopoDstUse, uint32(len(ti.uses)), ti.uses)
		addFill(GlsbSectionTopoDstBits, 0, 8, uint32(len(ti.bits)), ti.bits)
	}
	if len(dtab) > 0 {
		addFill(GlsbSectionDisabledNameIndex, 0, SizeGlsbDisabledName, uint32(len(dtab)), dtab)
	}
	data, err := b.Build()
	return data, warn, err
}

// n2t renders a wire-format name as text without the trailing dot.
func n2t(w []byte) string {
	var out []byte
	for p := 0; p < len(w) && w[p] != 0; p += 1 + int(w[p]) {
		if len(out) > 0 {
			out = append(out, '.')
		}
		out = append(out, w[p+1:p+1+int(w[p])]...)
	}
	return string(out)
}
