package format

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// SecParams is the sec.snap payload (next/schema/05_sec.md). Field order and
// sizes must match src/clxg_sec.h byte for byte; the cross test checks it.
type SecParams struct {
	Global      SecGlobal
	Capacity    SecCapacity
	DDoS        SecDDoS
	Tunnel      SecTunnel
	DomainGuard SecDomainGuard
	FailRcode   SecFailRcode
	Gray        SecGray
	Cache       SecCacheProtect
	ExemptNets  []SecExemptNet
	// RateLimits are the rate limit rules (05_sec.md 11); nil or empty: no
	// rate limit sections.
	RateLimits *SecRateLimits
	// IPLists are the online IP lists (05_sec.md 3.4, 3.3): blacklist,
	// whitelist and manual bans, built with NewSecIPList or
	// NewSecIPListAddr; empty: no
	// IP_LISTS section (no lists).
	IPLists []SecIPList
	// EcsSources are the trusted ECS sources (05_sec.md 3.5, 4.1, 11-27),
	// built with NewSecEcsSource; empty: no ECS_SOURCES section, every ECS
	// is valid. Security and scheduling share the list.
	EcsSources []SecEcsSource
}

type SecGlobal struct {
	AttackMode       uint8 // AttackMode* (05_sec.md 3.1)
	AggV4Prefix      uint8
	AggV6Prefix      uint8
	_pad0            [1]byte
	WindowS          uint32
	OnlineIdleS      uint32
	DomainIdleS      uint32
	EventLogMask     uint32 // EventLog* bits (05_sec.md 3.1, 11-23); 0 = neither category is written
	NodataSOATTL     uint32
	NodataSOAMinimum uint32
	_pad1            uint32
	WarmupUntilMs    uint64 // CLOCK_REALTIME ms; now < it: no "untrusted" checks; 0 = none
	// ViolationKeepS (3.2, 11-25): ONLINE entries with a violation count are
	// kept until idle this long (seconds), however short OnlineIdleS is
	// (04_state_file.md 4; 14_limits.md item 1a). 0 = 86400 in the plugin.
	// The agent must not write less than OnlineIdleS (the plugin uses the
	// larger of the two).
	ViolationKeepS uint32
	// SchedChangeIntervalS (5.0, offset 44, plan 22 3.4): the least time
	// between two scheduling-change events (type 9) of one key, seconds,
	// 1..300; 0 = 5 in the plugin. Only read with EventLogSchedChange.
	SchedChangeIntervalS uint32
	// PreferEcs (4.1, offset 48): the security checks use the ECS address
	// when the query carries a valid one (requirement 04 防护配置 5,
	// 05_sec.md 3.5); false = packet source (the default).
	PreferEcs uint8
	// TrustEcsOnly (5.2, offset 49): 安全防护【只信任ECS来源】(requirement 04
	// 防护配置 5.6, 05_sec.md 3.5); false = an empty ECS_SOURCES list trusts
	// every ECS, true = an empty list trusts none (packet source only).
	TrustEcsOnly uint8
	// NotSchedMergeS (5.3, offset 50): the least seconds between two
	// not-scheduled events (type 10) of one (reason, query name), 1..3600;
	// 0 = 60 in the plugin (52_not_glsb_reason_event.md).
	NotSchedMergeS uint16
	// NotSchedRatePerS (5.3, offset 52): the process-wide rate of
	// not-scheduled events, per second, 1..100000; 0 = 200 in the plugin.
	NotSchedRatePerS uint32
	// SchedAbnormalMergeS (5.4, offset 56, plan 57): the least seconds
	// between two scheduling anomaly events (types 1, 2, 7) of one key,
	// 1..3600; 0 = 60 in the plugin. Only read with EventLogSchedule.
	SchedAbnormalMergeS uint16
	_pad2               uint16 // offset 58, written 0
	// SchedAbnormalRatePerS (5.4, offset 60): the process-wide rate of
	// scheduling anomaly events (types 1, 2, 7), per second, 1..100000;
	// 0 = 200 in the plugin.
	SchedAbnormalRatePerS uint32
	// SchedChangeRatePerS (5.4, offset 64): the process-wide rate of
	// scheduling change events (type 9), per second, 1..100000; 0 = 500 in
	// the plugin. Only read with EventLogSchedChange.
	SchedChangeRatePerS uint32
	_reserved2          uint32 // offset 68, written 0
}

// Protection modes, sec_global.attack_mode (05_sec.md 3.1, 11-18).
const (
	AttackModeOff     uint8 = 0 // no checks, no counts, no online IP statistics
	AttackModeStats   uint8 = 1 // online IP statistics and domain answer flags only (default)
	AttackModeObserve uint8 = 2 // checks, counts and events; every action read as "observe"
	AttackModeProtect uint8 = 3 // checks and the configured actions
)

// Event categories, sec_global.event_log_mask (05_sec.md 3.1, 11-23): a set
// bit makes the plugin write the events of the category. Load failures
// (type 6) are always written.
const (
	EventLogSecurity uint32 = 1 << 0 // types 3, 4, 8
	EventLogSchedule uint32 = 1 << 1 // types 1, 2, 7 (scheduling anomalies)
	// EventLogSchedChange (5.0, plan 22 3.1): scheduling changes, type 9.
	// The agent writes it together with EventLogSchedule (the level
	// "scheduling changes" includes the anomalies); levels off / anomalies
	// / changes = 0 / bit 1 / bits 1 and 2.
	EventLogSchedChange uint32 = 1 << 2
	// EventLogNotSched (5.3, 12-25): not-scheduled events (type 10), an
	// independent switch (52_not_glsb_reason_event.md); off by default.
	EventLogNotSched uint32 = 1 << 3
)

// SecFormatMajor is the sec.snap format major version (2 since 11-18:
// attack_enable became the four-value attack_mode; 3 since 11-23: the
// reserved u32 of GLOBAL, written 0 and ignored, became event_log_mask where
// 0 turns events off; 4 since 11-26: the IP_LISTS elements got a prefix
// length, so an element can be a network, which a 3.x reader would take as
// a single address; 5 since 11-27, plan 23: the lists of the three kinds
// may cross, and the plugin takes the longest prefix as the one in effect,
// so a 4.x reader decides a black /24 plus a white /32 inside it
// differently, another changed meaning, 00_common.md 8.2 rule 2).
const (
	SecFormatMajor uint16 = 5
	// 1 since 12-03: RATE_GEO kind 3, a region a rate limit geo source
	// excludes (the rule matches a client in a kind 1 region of it and in
	// no kind 3 region of it). 0 since 5.0. The 4.3 fields of plan 22 batch two are part of 5.0
	// (merged into 5.0, never released as 4.3): event_log_mask bit 2
	// (scheduling changes, type 9), GLOBAL SchedChangeIntervalS at offset 44,
	// CAPACITY SchedTrackEntries used by the plugin. Up to 4.2 the minors
	// added: optional RATE_RULE_NAMES (section 17), GLOBAL ViolationKeepS (0
	// reads as 86400), optional IP_LISTS (section 18, iplist.go), GLOBAL
	// PreferEcs and the optional ECS_SOURCES section (19, ecssource.go),
	// CAPACITY SecEventRingSlots/SchedEventRingSlots/SchedTrackEntries (4.2).
	// 2 since 12-07: GLOBAL TrustEcsOnly at offset 49 (5.2); 0 reads as off.
	// 3 since 12-25: GLOBAL NotSchedMergeS at offset 50 (0 = 60) and
	// NotSchedRatePerS at offset 52 (0 = 200); event_log_mask bit 3.
	// 4 since 12-27: GLOBAL SchedAbnormalMergeS at offset 56 (0 = 60),
	// SchedAbnormalRatePerS at offset 60 (0 = 200), SchedChangeRatePerS at
	// offset 64 (0 = 500); the struct grew from 64 to 72 bytes (57
	// sched_event_abnormal_merge.md; no compatibility: the plugin requires
	// a GLOBAL section of at least 72 bytes, a 64-byte 5.3 file reads as no
	// GLOBAL).
	SecFormatMinor uint16 = 4
)

type SecCapacity struct {
	OnlineSlots    uint32
	DomainSlots    uint32
	CacheBudgetMB  uint32
	GlsbStatSlots  uint32
	CmdRingSlots   uint32
	EventRingSlots uint32 // the system event ring (3.0: section 8 only); 0 = 4096
	// SecEventRingSlots and SchedEventRingSlots (4.2, format 3.0): the two
	// event rings of 04_state_file.md 8.2; 0 = 131072 each.
	SecEventRingSlots   uint32
	SchedEventRingSlots uint32
	// SchedTrackEntries (4.2; used by the plugin since 5.0): entries of the
	// scheduling-change table, plugin memory, a power of 2 (the plugin
	// rounds down otherwise); 0 = 1048576. It does not size the state
	// file; it is read when the table is first allocated (the level
	// "scheduling changes" first turned on), later changes need a named
	// restart.
	SchedTrackEntries uint32
	_reserved         [12]byte
}

// SecAction is the shared "what to do on a hit" block (05_sec.md section 4).
type SecAction struct {
	DenyAction    uint8
	BanEnable     uint8
	BanSubnet     uint8
	BanMode       uint8
	BanSeconds    uint32
	BanViolations uint32
	QosLimit      uint32
	RedirectV4    [4]byte
	RedirectV6    [16]byte
	_reserved     [28]byte
}

// Deny actions (05_sec.md 4.1).
const (
	DenyObserve  uint8 = 0
	DenyDrop     uint8 = 1
	DenyNXDOMAIN uint8 = 2
	DenyRefused  uint8 = 3
	DenyNotimp   uint8 = 4
	DenyRedirect uint8 = 5
	DenyTCP      uint8 = 6
	DenyNODATA   uint8 = 7
)

// Ban modes (05_sec.md 4.2).
const (
	BanDeny uint8 = 0
	BanQos  uint8 = 1
	BanGray uint8 = 2
)

// Exemption module bits (05_sec.md 3.3).
const (
	ModDDoS        uint8 = 1 << 0
	ModTunnel      uint8 = 1 << 1
	ModDomainGuard uint8 = 1 << 2
	ModFailRcode   uint8 = 1 << 3
	ModGray        uint8 = 1 << 4
	ModCache       uint8 = 1 << 5
	ModRateLimit   uint8 = 1 << 6 // rate limit rules (11-19)
)

type SecExemptNet struct {
	Family    uint8
	PrefixLen uint8
	Modules   uint8
	_pad0     [5]byte
	Addr      [16]byte
}

type SecDDoSLevel struct {
	Concurrent uint32
	Requests   uint32
	Untrusted  uint32
	Abnormal   uint32
}

type SecDDoS struct {
	Enable         uint8
	_pad0          [7]byte
	IP             SecDDoSLevel
	Subnet         SecDDoSLevel
	_reserved0     [8]byte
	Act            SecAction
	AbnormalQtypes [8192]byte
}

// SetQtypeBit sets query type q in a query type bitmap (00_common.md 3.11:
// bit n is bit n%8 of byte n/8, low bit first).
func SetQtypeBit(bm []byte, q uint16) {
	if int(q)/8 < len(bm) {
		bm[q/8] |= 1 << (q % 8)
	}
}

// DefaultTunnelCommonQtypes are the tunnel common query types of tunnel
// feature 6 by default (next/docs/04_sec_requirements.md 6.2): TXT, NULL,
// CNAME, ANY and the private use types 65280~65534.
func DefaultTunnelCommonQtypes() []uint16 {
	out := []uint16{5, 10, 16, 255}
	for q := 65280; q <= 65534; q++ {
		out = append(out, uint16(q))
	}
	return out
}

// Tunnel feature bits (05_sec.md 6).
const (
	TFeatCharDist  uint8 = 1 << 0
	TFeatQtypeDist uint8 = 1 << 1
	TFeatSizeRatio uint8 = 1 << 2
	TFeatSignature uint8 = 1 << 3
	TFeatLongName  uint8 = 1 << 4
	TFeatSubdomain uint8 = 1 << 5
	TFeatLowTTL    uint8 = 1 << 6
)

type SecTunnel struct {
	Enable        uint8
	VoteThreshold uint8
	FeatureMask   uint8
	HoldWindows   uint8
	SampleWindows uint8
	_pad0         [3]byte
	MaxClients    uint32
	MaxZones      uint32

	CDMinLen       uint16
	CDEntropyMilli uint16
	CDDeviateChars uint16
	_pad1          [2]byte
	CDMinSamples   uint32

	QDRatioPct   uint16
	_pad2        [2]byte
	QDMinQueries uint32

	SRLowMilli     uint32
	SRHighMilli    uint32
	SRMinResponses uint32

	SigHits uint32

	LNSubLen    uint16
	LNSubLabels uint8
	LNLabelLen  uint8
	LNRequests  uint32

	SCNames uint32
	SCChars uint32

	LTTTLs         uint32
	LTMinResponses uint32
	LTRatioMilli   uint32

	ZMilli  uint16
	_pad3   [2]byte
	CharPpm [36]uint32

	Act        SecAction
	DenyQtypes [8192]byte
	// QDCommonQtypes is the bitmap of the tunnel common query types of
	// feature 6; all zero means the feature never hits.
	QDCommonQtypes [8192]byte
}

// Domain guard policies (05_sec.md 7.1).
const (
	PolicyOnlyWhite  uint8 = 1
	PolicyOnlyBlack  uint8 = 2
	PolicyWhiteFirst uint8 = 3
	PolicyBlackFirst uint8 = 4
)

type SecDomainGuard struct {
	Enable              uint8
	Policy              uint8
	_pad0               [2]byte
	UntrustedConcurrent uint32
	DomainConcurrent    uint32
	DomainRequests      uint32
	_reserved           [16]byte
	Act                 SecAction
	WhiteCategories     [64]byte
	BlackCategories     [64]byte
}

type SecFailRcode struct {
	Enable uint8
	_pad0  [3]byte
	Limit  uint32
	Act    SecAction
	Rcodes [512]byte
}

type SecGray struct {
	Enable        uint8
	DenyUntrusted uint8
	_pad0         [2]byte
	WindowLimit   uint32
	DailyLimit    uint32
	_pad1         [4]byte
}

type SecCacheProtect struct {
	Enable       uint8
	PoisonEnable uint8
	FlushCache   uint8
	SnoopEnable  uint8
	RandomTTL    uint8
	_pad0        [3]byte
	LowTTLS      uint32
	LowTTLLimit  uint32
	RD0Limit     uint32
	RandTTLMin   uint32
	RandTTLMax   uint32
	// _pad1 keeps Act 8-byte aligned, as in src/clxg_sec.h.
	_pad1     [4]byte
	Act       SecAction
	_reserved [16]byte
}

// Sizes of the C structures; mirrored here so the encoder can assert.
const (
	SizeSecGlobal       = 72 // 64 in 5.3
	SizeSecCapacity     = 48
	SizeSecAction       = 64
	SizeSecExemptNet    = 24
	SizeSecDDoS         = 8304
	SizeSecTunnel       = 16676
	SizeSecDomainGuard  = 224
	SizeSecFailRcode    = 584
	SizeSecGray         = 16
	SizeSecCacheProtect = 112
)

// EncodeSecParams serialises p into section images (id -> bytes), in the
// order required by 05_sec.md section 2.
func EncodeSecParams(p *SecParams) (map[uint32][]byte, error) {
	out := make(map[uint32][]byte, 9)
	out[SecSectionGlobal] = encodeSecGlobal(&p.Global)
	out[SecSectionCapacity] = encodeSecCapacity(&p.Capacity)
	out[SecSectionDDoS] = encodeSecDDoS(&p.DDoS)
	out[SecSectionTunnel] = encodeSecTunnel(&p.Tunnel)
	out[SecSectionDomainGuard] = encodeSecDomainGuard(&p.DomainGuard)
	out[SecSectionFailRcode] = encodeSecFailRcode(&p.FailRcode)
	out[SecSectionGray] = encodeSecGray(&p.Gray)
	out[SecSectionCacheProt] = encodeSecCacheProtect(&p.Cache)
	if len(p.ExemptNets) > IPListMaxEntries {
		return nil, fmt.Errorf("exempt nets: %d entries, at most %d", len(p.ExemptNets), IPListMaxEntries)
	}
	ex := make([]byte, len(p.ExemptNets)*SizeSecExemptNet)
	for i := range p.ExemptNets {
		if err := checkSecExemptNet(&p.ExemptNets[i]); err != nil {
			return nil, fmt.Errorf("exempt net %d: %w", i, err)
		}
		encodeSecExemptNet(&p.ExemptNets[i], ex[i*SizeSecExemptNet:])
	}
	out[SecSectionExemptNets] = ex
	return out, nil
}

// BuildSecSnap assembles a complete sec.snap image.
func BuildSecSnap(p *SecParams, version uint64, producer string, geoVersion uint64) ([]byte, error) {
	secs, err := EncodeSecParams(p)
	if err != nil {
		return nil, err
	}
	b := New(FileSecParams, SecFormatMajor, SecFormatMinor, version, producer)
	if geoVersion != 0 {
		b.Dep(FileGeo, geoVersion)
	}
	order := []struct {
		id  uint32
		str uint32
	}{
		{SecSectionGlobal, 0},
		{SecSectionCapacity, 0},
		{SecSectionDDoS, 0},
		{SecSectionTunnel, 0},
		{SecSectionDomainGuard, 0},
		{SecSectionFailRcode, 0},
		{SecSectionGray, 0},
		{SecSectionCacheProt, 0},
		{SecSectionExemptNets, SizeSecExemptNet},
	}
	for _, o := range order {
		data := secs[o.id]
		var count uint32
		if o.str != 0 {
			count = uint32(len(data)) / o.str
		}
		b.AddSection(o.id, SectionRequired, o.str, count, data)
	}
	if err := addRateSections(b, p.RateLimits); err != nil {
		return nil, err
	}
	if err := addIPListSection(b, p.IPLists); err != nil {
		return nil, err
	}
	if err := addEcsSourceSection(b, p.EcsSources); err != nil {
		return nil, err
	}
	return b.Build()
}

func putAction(a *SecAction, b []byte) {
	b[0] = a.DenyAction
	b[1] = a.BanEnable
	b[2] = a.BanSubnet
	b[3] = a.BanMode
	le := binary.LittleEndian
	le.PutUint32(b[4:], a.BanSeconds)
	le.PutUint32(b[8:], a.BanViolations)
	le.PutUint32(b[12:], a.QosLimit)
	copy(b[16:20], a.RedirectV4[:])
	copy(b[20:36], a.RedirectV6[:])
}

func encodeSecGlobal(g *SecGlobal) []byte {
	b := make([]byte, SizeSecGlobal)
	b[0], b[1], b[2] = g.AttackMode, g.AggV4Prefix, g.AggV6Prefix
	le := binary.LittleEndian
	le.PutUint32(b[4:], g.WindowS)
	le.PutUint32(b[8:], g.OnlineIdleS)
	le.PutUint32(b[12:], g.DomainIdleS)
	le.PutUint32(b[16:], g.EventLogMask)
	le.PutUint32(b[20:], g.NodataSOATTL)
	le.PutUint32(b[24:], g.NodataSOAMinimum)
	le.PutUint64(b[32:], g.WarmupUntilMs)
	le.PutUint32(b[40:], g.ViolationKeepS)
	le.PutUint32(b[44:], g.SchedChangeIntervalS)
	b[48] = g.PreferEcs
	b[49] = g.TrustEcsOnly
	le.PutUint16(b[50:], g.NotSchedMergeS)
	le.PutUint32(b[52:], g.NotSchedRatePerS)
	le.PutUint16(b[56:], g.SchedAbnormalMergeS)
	// 58..59 _pad2: written 0
	le.PutUint32(b[60:], g.SchedAbnormalRatePerS)
	le.PutUint32(b[64:], g.SchedChangeRatePerS)
	// 68..71 _reserved2: written 0
	return b
}

func encodeSecCapacity(c *SecCapacity) []byte {
	b := make([]byte, SizeSecCapacity)
	le := binary.LittleEndian
	for i, v := range []uint32{c.OnlineSlots, c.DomainSlots, c.CacheBudgetMB, c.GlsbStatSlots, c.CmdRingSlots, c.EventRingSlots,
		c.SecEventRingSlots, c.SchedEventRingSlots, c.SchedTrackEntries} {
		le.PutUint32(b[i*4:], v)
	}
	return b
}

func encodeSecExemptNet(n *SecExemptNet, b []byte) {
	b[0], b[1], b[2] = n.Family, n.PrefixLen, n.Modules
	copy(b[8:24], n.Addr[:])
}

// checkSecExemptNet checks an exempt network (05_sec.md 3.3): family 4/6,
// IPv4 as ::ffff:a.b.c.d, prefix length 0..bits (the management accepts /0),
// host bits 0, and a non-zero module bitmap.
func checkSecExemptNet(e *SecExemptNet) error {
	if e.Modules == 0 {
		return fmt.Errorf("modules 0")
	}
	bits := 128
	switch e.Family {
	case 4:
		if !netip.AddrFrom16(e.Addr).Is4In6() {
			return fmt.Errorf("IPv4 element %x not ::ffff:a.b.c.d", e.Addr)
		}
		bits = 32
	case 6:
	default:
		return fmt.Errorf("family %d", e.Family)
	}
	if int(e.PrefixLen) > bits {
		return fmt.Errorf("family %d prefix length %d", e.Family, e.PrefixLen)
	}
	ip := netip.AddrFrom16(e.Addr)
	if e.Family == 4 {
		ip = ip.Unmap()
	}
	if p, _ := ip.Prefix(int(e.PrefixLen)); p.Addr() != ip {
		return fmt.Errorf("%v/%d: host bits set", ip, e.PrefixLen)
	}
	return nil
}

func encodeSecDDoS(d *SecDDoS) []byte {
	b := make([]byte, SizeSecDDoS)
	b[0] = d.Enable
	le := binary.LittleEndian
	for i, l := range []SecDDoSLevel{d.IP, d.Subnet} {
		off := 8 + i*16
		le.PutUint32(b[off:], l.Concurrent)
		le.PutUint32(b[off+4:], l.Requests)
		le.PutUint32(b[off+8:], l.Untrusted)
		le.PutUint32(b[off+12:], l.Abnormal)
	}
	putAction(&d.Act, b[48:])
	copy(b[112:], d.AbnormalQtypes[:])
	return b
}

func encodeSecTunnel(t *SecTunnel) []byte {
	b := make([]byte, SizeSecTunnel)
	le := binary.LittleEndian
	b[0], b[1], b[2], b[3], b[4] = t.Enable, t.VoteThreshold, t.FeatureMask, t.HoldWindows, t.SampleWindows
	le.PutUint32(b[8:], t.MaxClients)
	le.PutUint32(b[12:], t.MaxZones)
	le.PutUint16(b[16:], t.CDMinLen)
	le.PutUint16(b[18:], t.CDEntropyMilli)
	le.PutUint16(b[20:], t.CDDeviateChars)
	le.PutUint32(b[24:], t.CDMinSamples)
	le.PutUint16(b[28:], t.QDRatioPct)
	le.PutUint32(b[32:], t.QDMinQueries)
	le.PutUint32(b[36:], t.SRLowMilli)
	le.PutUint32(b[40:], t.SRHighMilli)
	le.PutUint32(b[44:], t.SRMinResponses)
	le.PutUint32(b[48:], t.SigHits)
	le.PutUint16(b[52:], t.LNSubLen)
	b[54], b[55] = t.LNSubLabels, t.LNLabelLen
	le.PutUint32(b[56:], t.LNRequests)
	le.PutUint32(b[60:], t.SCNames)
	le.PutUint32(b[64:], t.SCChars)
	le.PutUint32(b[68:], t.LTTTLs)
	le.PutUint32(b[72:], t.LTMinResponses)
	le.PutUint32(b[76:], t.LTRatioMilli)
	le.PutUint16(b[80:], t.ZMilli)
	for i, v := range t.CharPpm {
		le.PutUint32(b[84+i*4:], v)
	}
	putAction(&t.Act, b[228:])
	copy(b[292:], t.DenyQtypes[:])
	copy(b[8484:], t.QDCommonQtypes[:])
	return b
}

func encodeSecDomainGuard(g *SecDomainGuard) []byte {
	b := make([]byte, SizeSecDomainGuard)
	b[0], b[1] = g.Enable, g.Policy
	le := binary.LittleEndian
	le.PutUint32(b[4:], g.UntrustedConcurrent)
	le.PutUint32(b[8:], g.DomainConcurrent)
	le.PutUint32(b[12:], g.DomainRequests)
	putAction(&g.Act, b[32:])
	copy(b[96:], g.WhiteCategories[:])
	copy(b[160:], g.BlackCategories[:])
	return b
}

func encodeSecFailRcode(f *SecFailRcode) []byte {
	b := make([]byte, SizeSecFailRcode)
	b[0] = f.Enable
	binary.LittleEndian.PutUint32(b[4:], f.Limit)
	putAction(&f.Act, b[8:])
	copy(b[72:], f.Rcodes[:])
	return b
}

func encodeSecGray(g *SecGray) []byte {
	b := make([]byte, SizeSecGray)
	b[0], b[1] = g.Enable, g.DenyUntrusted
	le := binary.LittleEndian
	le.PutUint32(b[4:], g.WindowLimit)
	le.PutUint32(b[8:], g.DailyLimit)
	return b
}

func encodeSecCacheProtect(c *SecCacheProtect) []byte {
	b := make([]byte, SizeSecCacheProtect)
	b[0], b[1], b[2], b[3], b[4] = c.Enable, c.PoisonEnable, c.FlushCache, c.SnoopEnable, c.RandomTTL
	le := binary.LittleEndian
	le.PutUint32(b[8:], c.LowTTLS)
	le.PutUint32(b[12:], c.LowTTLLimit)
	le.PutUint32(b[16:], c.RD0Limit)
	le.PutUint32(b[20:], c.RandTTLMin)
	le.PutUint32(b[24:], c.RandTTLMax)
	putAction(&c.Act, b[32:])
	return b
}

// DefaultSecParams returns the defaults of 05_sec.md, so that a fresh
// installation runs with the documented behaviour.
func DefaultSecParams() *SecParams {
	p := &SecParams{}
	p.Global = SecGlobal{
		AttackMode: AttackModeOff, AggV4Prefix: 24, AggV6Prefix: 64, // 04 全局配置 1 (11-20): off
		WindowS: 60, OnlineIdleS: 3600, DomainIdleS: 3600, ViolationKeepS: 86400, // 14_limits 1a (11-25)
		NodataSOATTL: 60, NodataSOAMinimum: 60,
		EventLogMask:   0,                         // security and scheduling logs off (11_event_log_requirements 7.1, 11-23)
		NotSchedMergeS: 60, NotSchedRatePerS: 200, // 52_not_glsb_reason_event.md defaults (5.3)
		SchedAbnormalMergeS: 60, SchedAbnormalRatePerS: 200, SchedChangeRatePerS: 500, // 57_sched_event_abnormal_merge.md defaults (5.4)
	}
	p.Capacity = SecCapacity{OnlineSlots: 262144, DomainSlots: 262144, CacheBudgetMB: 64, GlsbStatSlots: 65536, CmdRingSlots: 1024, EventRingSlots: 65536}
	// next/docs/04_sec_requirements.md DDoS: Dos 100/100/100/100, DDos 1000/1000/100/1000
	p.DDoS.IP = SecDDoSLevel{Concurrent: 100, Requests: 100, Untrusted: 100, Abnormal: 100}
	p.DDoS.Subnet = SecDDoSLevel{Concurrent: 1000, Requests: 1000, Untrusted: 100, Abnormal: 1000}
	p.Tunnel = SecTunnel{
		VoteThreshold: 0, HoldWindows: 10, SampleWindows: 10, // 04 隧道 4 (12-03): 0, features off
		MaxClients: 65535, MaxZones: 4096,
		CDMinLen: 16, CDEntropyMilli: 3200, CDDeviateChars: 15, CDMinSamples: 1000,
		QDRatioPct: 80, QDMinQueries: 200,
		SRLowMilli: 1200, SRHighMilli: 15000, SRMinResponses: 100,
		SigHits: 1, LNSubLen: 50, LNSubLabels: 6, LNLabelLen: 50, LNRequests: 30,
		SCNames: 500, SCChars: 20000,
		LTTTLs: 1, LTMinResponses: 25, LTRatioMilli: 800,
		ZMilli: 4000,
	}
	for _, q := range DefaultTunnelCommonQtypes() {
		SetQtypeBit(p.Tunnel.QDCommonQtypes[:], q)
	}
	p.DomainGuard.Policy = PolicyOnlyBlack
	p.DomainGuard.UntrustedConcurrent = 100 // 域名防护 4~6: 100, 0, 0
	p.FailRcode.Limit = 50
	p.Gray = SecGray{DenyUntrusted: 0, WindowLimit: 10, DailyLimit: 100} // 灰度 1 (11-20): off
	p.Cache = SecCacheProtect{LowTTLS: 10, LowTTLLimit: 100, RD0Limit: 100, RandTTLMin: 1, RandTTLMax: 60}
	// 04 防护动作 5 (11-20): every module's deny action is NODATA by default.
	// 联动封禁 1~5: the linked ban is off; violations 10, 600 s, rate limit 10.
	for _, a := range []*SecAction{&p.DDoS.Act, &p.Tunnel.Act, &p.DomainGuard.Act, &p.FailRcode.Act, &p.Cache.Act} {
		a.DenyAction = DenyNODATA
		a.BanViolations, a.BanSeconds, a.QosLimit = DefaultBanViolations, DefaultBanSeconds, DefaultBanQosLimit
	}
	return p
}

// Defaults of the linked ban parameters (next/docs/04_sec_requirements.md
// 联动封禁 3~5). With the ban on the ranges, none containing 0, are
// [1,10000], [1,86400] and [1,1000000]; with it off the values are whatever
// was configured and the plugin does not read them.
const (
	DefaultBanViolations = 10
	DefaultBanSeconds    = 600
	DefaultBanQosLimit   = 10
)

// CheckSecSectionSizes lets a test assert that what we encode has the size
// the C header declares.
func CheckSecSectionSizes(secs map[uint32][]byte) error {
	want := map[uint32]int{
		SecSectionGlobal:      SizeSecGlobal,
		SecSectionCapacity:    SizeSecCapacity,
		SecSectionDDoS:        SizeSecDDoS,
		SecSectionTunnel:      SizeSecTunnel,
		SecSectionDomainGuard: SizeSecDomainGuard,
		SecSectionFailRcode:   SizeSecFailRcode,
		SecSectionGray:        SizeSecGray,
		SecSectionCacheProt:   SizeSecCacheProtect,
	}
	for id, n := range want {
		if len(secs[id]) != n {
			return fmt.Errorf("section %d is %d bytes, want %d", id, len(secs[id]), n)
		}
	}
	return nil
}

// ---- ECS trusted sources (05_sec.md 3.5, sec.snap 4.1, 11-27) ----

const (
	// SizeSecEcsSource is the size of one element (struct sec_ecs_source).
	SizeSecEcsSource = 32
	// EcsSourceMaxEntries is the most elements the plugin accepts
	// (CLXG_ECS_MAX); a larger section makes it reject the whole file.
	// The management allows 1000 (14_limits item 29a).
	EcsSourceMaxEntries = 4096
)

// SecEcsSource is one trusted ECS source, byte for byte struct
// sec_ecs_source (05_sec.md 3.5): the same layout as SecIPList, Kind is
// written 0 and not read. The list holds trusted *sources* (the packet
// source of a forwarder or public resolver), not ECS values: an ECS is
// valid only when the packet source is covered (requirement 04 "ECS 可信
// 来源"). Build it with NewSecEcsSource.
type SecEcsSource struct {
	Family    uint8 // 4 / 6
	Kind      uint8 // written 0, not read
	PrefixLen uint8 // IPv4 1~32, IPv6 1~128; a single address 32 / 128
	_pad0     [5]byte
	Unused    uint64   // written 0
	Addr      [16]byte // network address; IPv4 as ::ffff:a.b.c.d
}

// NewSecEcsSource makes the element of the network addr/prefixLen, prefixLen
// in addr's family (IPv4 1~32, IPv6 1~128). An IPv4-mapped IPv6 address
// (::ffff:a.b.c.d) is taken as the IPv4 address; a zone, a prefix length out
// of range and host bits that are not 0 are errors.
func NewSecEcsSource(addr netip.Addr, prefixLen uint8) (SecEcsSource, error) {
	var e SecEcsSource
	if !addr.IsValid() || addr.Zone() != "" {
		return e, fmt.Errorf("ecs source: invalid address %v", addr)
	}
	addr = addr.Unmap()
	if prefixLen == 0 || int(prefixLen) > addr.BitLen() {
		return e, fmt.Errorf("ecs source: %v/%d: prefix length out of range", addr, prefixLen)
	}
	if p, _ := addr.Prefix(int(prefixLen)); p.Addr() != addr {
		return e, fmt.Errorf("ecs source: %v/%d: host bits set (%v)", addr, prefixLen, p)
	}
	e.Family, e.PrefixLen, e.Addr = 6, prefixLen, addr.As16()
	if addr.Is4() {
		e.Family = 4
	}
	return e, nil
}

// EncodeSecEcsSources serialises the list (empty: nil, no section).
func EncodeSecEcsSources(list []SecEcsSource) ([]byte, error) {
	if len(list) == 0 {
		return nil, nil
	}
	if len(list) > EcsSourceMaxEntries {
		return nil, fmt.Errorf("ecs sources: %d entries, the plugin accepts %d", len(list), EcsSourceMaxEntries)
	}
	out := make([]byte, len(list)*SizeSecEcsSource)
	for i := range list {
		e := &list[i]
		if err := checkSecEcsSource(e); err != nil {
			return nil, fmt.Errorf("ecs source %d: %w", i, err)
		}
		b := out[i*SizeSecEcsSource:]
		b[0], b[1], b[2] = e.Family, 0, e.PrefixLen
		copy(b[16:32], e.Addr[:])
	}
	return out, nil
}

// checkSecEcsSource applies the checks of NewSecEcsSource to a stored
// element (05_sec.md 3.5, clxg_ecs_validate): family 4/6, IPv4 as
// ::ffff:a.b.c.d, prefix length 1..bits, host bits 0.
func checkSecEcsSource(e *SecEcsSource) error {
	bits := 128
	switch e.Family {
	case 4:
		if !netip.AddrFrom16(e.Addr).Is4In6() {
			return fmt.Errorf("IPv4 element %x not ::ffff:a.b.c.d", e.Addr)
		}
		bits = 32
	case 6:
	default:
		return fmt.Errorf("family %d", e.Family)
	}
	if e.PrefixLen == 0 || int(e.PrefixLen) > bits {
		return fmt.Errorf("family %d prefix length %d", e.Family, e.PrefixLen)
	}
	ip := netip.AddrFrom16(e.Addr)
	if e.Family == 4 {
		ip = ip.Unmap()
	}
	if p, _ := ip.Prefix(int(e.PrefixLen)); p.Addr() != ip {
		return fmt.Errorf("%v/%d: host bits set", ip, e.PrefixLen)
	}
	return nil
}

func addEcsSourceSection(b *Builder, list []SecEcsSource) error {
	data, err := EncodeSecEcsSources(list)
	if err != nil || data == nil {
		return err
	}
	b.AddSection(SecSectionEcsSources, 0, SizeSecEcsSource, uint32(len(list)), data)
	return nil
}
