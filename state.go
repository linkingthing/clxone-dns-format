package format

// state.dat (next/schema/04_state_file.md). The plugin creates and writes
// the file; the agent reads it (StateReader, state_reader.go) and writes
// only the command ring. The records below mirror src/clxg_state.h;
// binary.Size equals the C sizeof (cross test).

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
)

const (
	STSectionStatus         uint32 = 1
	STSectionOnline         uint32 = 2
	STSectionDomains        uint32 = 3
	STSectionCache          uint32 = 4
	STSectionGlsbStats      uint32 = 5
	STSectionCounters       uint32 = 6
	STSectionCmdRing        uint32 = 7
	STSectionEventRing      uint32 = 8
	STSectionTunnelClients  uint32 = 9
	STSectionTunnelZones    uint32 = 10
	STSectionRateStats      uint32 = 11 // optional, format 1.1 (05_sec.md 11.5)
	STSectionViewRec        uint32 = 12 // optional, format 1.2 (04_state_file.md 7.5)
	STSectionSecEventRing   uint32 = 13 // required, format 3.0: security events 3, 4, 8 (04 8.2)
	STSectionSchedEventRing uint32 = 14 // required, format 3.0: scheduling events 1, 2, 7 (04 8.2)
	STSectionGrayDay        uint32 = 15 // required, format 7.0: gray daily limit counts (04 7.6)
)

// Event rings (04 8.2, format 3.0): EventReader takes one of these.
const (
	RingSystem   = iota // section 8: type 6 and later "other" types
	RingSecurity        // section 13: types 3, 4, 8
	RingSchedule        // section 14: types 1, 2, 7, 9
)

const (
	SizeSTStatus   = 256
	SizeSTOnline   = 512
	SizeSTGrayDay  = 48 // 7.0: GRAY_DAY row (04 7.6)
	SizeSTDomain   = 352
	SizeSTCache    = 216
	SizeSTGlsbStat = 88
	// COUNTERS (04 7.3, 6.0): a shared header followed by count per-core
	// shards of SizeSTCounterShard bytes. SizeSTCounters is one shard's
	// section (used by tests that build a single-shard file).
	SizeSTCountersHeader   = 4360
	SizeSTCounterShard     = 3624
	SizeSTCounterViewShard = 24
	SizeSTCounters         = SizeSTCountersHeader + SizeSTCounterShard
	SizeSTCmd              = 256
	SizeSTEvent            = 1408 // 7.3 (type 9 candidate pool list, 04 8.3); 1152 in 5.0..7.2, 896 in 2.0..4.0, 704 in 1.3, 512 before
	SizeSTTunClient        = 88
	SizeSTTunZone          = 1560
	SizeSTRateStat         = 64
	SizeSTViewRec          = 32
	SizeSTViewRecShard     = SizeSTViewRec * STMaxViews // 2048: VIEW_REC per-core shard (04 7.5, 6.0)
	STMaxViews             = 64                         // COUNTERS views and VIEW_REC rows per shard
	STMaxShards            = 64                         // largest COUNTERS / VIEW_REC shard count
	STGrayDaySlots         = 65536                      // GRAY_DAY slots of a plugin file (04 7.6)
	STRingHeaderSize       = 64

	STFlagInUse     uint32 = 1 << 0
	STFlagTombstone uint32 = 1 << 1

	OnlineSubnet uint32 = 1 << 2
	// OnlineWhite, OnlineBlack, OnlineLocked (11-25) show what this
	// node's loaded sec.snap lists say about the entry's address: in the
	// whitelist, in the blacklist, manual ban running (OnlineListFlags,
	// iplist.go). Set by the plugin's queries and cleaner, never by
	// commands; network entries never carry them.
	OnlineWhite uint32 = 1 << 3
	OnlineBlack uint32 = 1 << 4
	// OnlineAutoBan: an entry ban is running (automatic, or command 2);
	// its end is BanUntilMs, its mode BanMode. BanUntilMs is not the
	// manual ban's end (that is in sec.snap only).
	OnlineAutoBan uint32 = 1 << 5
	OnlineLocked  uint32 = 1 << 6
	OnlineGeo     uint32 = 1 << 7 // region/ISP looked up in geo.snap (plugin 11-18, proposed for 04 section 4)
)

// Security denial event (type 3): data[272+8] is a flags byte since
// state.dat minor 1 (04 section 8.3); zero in files of minor 0.
const (
	EventDenyFlagsOff       = 272 + 8
	EventDenyObserved uint8 = 1 << 0 // observation mode: action and counted describe what was not carried out
)

// Rate limit event (type 8): data[272+15] is a flags byte with the same bit
// 0 as type 3 (04 section 8.3, 11-23); always zero in earlier plugins.
const (
	EventRateLimitFlagsOff       = 272 + 15
	EventRateLimitObserved uint8 = 1 << 0 // observation mode: action is the rule's, not carried out
)

// Security denial event (type 3): data[284..288) is a u32, the number of
// denials the event stands for (04 section 8.3, 11-25): the plugin writes at
// most one such event a second per client address and reason, merging the
// rest into the next one. 0 in events of earlier plugins, which wrote every
// denial: read it as 1 (DenyMerged).
const EventDenyMergedOff = 284

// DenyMerged is the number of denials a type 3 event stands for (at least 1).
func (e *STEvent) DenyMerged() uint32 {
	n := binary.LittleEndian.Uint32(e.Data[EventDenyMergedOff:])
	if n == 0 {
		return 1
	}
	return n
}

// Scheduling anomaly events (types 1, 2, 7) carry at data[280] (type 1),
// data[284] (type 2) and data[276] (type 7) a u32 (little-endian), the
// number of occurrences the event stands for, 1 based (04 section 8.3,
// state.dat 7.2, plan 57 sched_event_abnormal_merge.md). The bytes were
// written 0 before 7.2 and the len of each type did not change (784 / 848 /
// 656). 0 reads as 0 (the page shows "—"), not as 1.
const (
	EventSchedFailMergedOff      = 280 // type 1: scheduling failure NODATA
	EventSchedStaleMergedOff     = 284 // type 2: selected health-stale member
	EventSchedFailRcodeMergedOff = 276 // type 7: failed response code rewritten
)

// EventSchedMergedOff is the data offset of the merged count of a
// scheduling anomaly event type, or 0 for any other type.
func EventSchedMergedOff(eventType uint16) int {
	switch eventType {
	case 1:
		return EventSchedFailMergedOff
	case 2:
		return EventSchedStaleMergedOff
	case 7:
		return EventSchedFailRcodeMergedOff
	}
	return 0
}

// SchedMerged returns the number of occurrences a scheduling anomaly event
// (type 1, 2, 7) stands for (state.dat 7.2, plan 57). It returns 0 for
// another type, when Len does not cover the 4 bytes (a shorter event) and
// when the writer wrote 0; 0 is not read as 1.
func (e *STEvent) SchedMerged() uint32 {
	off := EventSchedMergedOff(e.Type)
	if off == 0 || off+4 > len(e.Data) || int(e.Len) < off+4 {
		return 0
	}
	return binary.LittleEndian.Uint32(e.Data[off:])
}

// StateFormatMajor is the state.dat format major version this library
// reads and the plugin writes (04 section 9). 7 (7.0, 12-24): required
// section 15 GRAY_DAY added (the gray daily limit counts in a table of
// their own, keyed by family/address/prefix_len, so reclaiming an ONLINE
// entry no longer loses them, 04 7.6); st_online lost Day and DayQueries
// (the rest is reserved, still 512 bytes); 6.x files are not read. 6 (6.0,
// 12-21): event ring sequence numbers start at 1 (head = last written, 0 =
// never written; slots are (seq-1) % count); COUNTERS and VIEW_REC are split
// into per-core shards (04 7.3, 7.5, 8.2); 6.1 (12-22): GLSB_STATS also holds
// one row per domain and resource pool (pool_id != 0, target_kind 0,
// target_id 0), the row layout is unchanged. 5 (5.0, 12-17, plan 46):
// type 9 carries the actual query name in the common qname and the GLSB
// domain's own name at 848..1104 (len 1104), via_alias is retired; st_event
// grew from 896 to 1152 bytes. 4 (4.0, 12-09): st_online lost the hourly
// counts (HourDay, HourQueries, HourServfail, HourDenied). 3 (3.0): two
// required event rings were added (sections 13, 14), section 8 keeps only
// system events, STATUS gained instance_id and degraded bit 8 is retired.
// 3.1 (12-07) made st_online byte 27 (was padding) BanReason.
// 7.1 (12-25): scheduling event type 10 (not scheduled: the query was a
// configured GLSB domain but did not enter GLSB scheduling, 52_not_glsb_reason_event.md);
// layout unchanged, only a new event type. 7.2 (12-27, plan 57
// sched_event_abnormal_merge.md): types 1, 2, 7 carry u32 merged at 280 /
// 284 / 276 in bytes written 0 before; len unchanged, layout unchanged.
// 7.3 (12-30): type 9 carries the candidate pool list at 1104..1360 (256
// bytes, pool names UTF-8, ", " separated, ascending pool stable id),
// pool_written at 329 and pool_total at 330; type 9 len 1104 -> 1360,
// st_event 1152 -> 1408, the three event ring strides 1408; the other event
// types keep their layout (the new area stays 0).
const (
	StateFormatMajor uint16 = 7
	StateFormatMinor uint16 = 3
)

// BanReasonNone is STOnline.BanReason with no entry ban (04 section 4, 3.1).
const BanReasonNone uint8 = 0xFF

// Names in an event (04 section 8.3; state.dat 1.3, 11-23; 2.0, 11-25):
// NUL-padded UTF-8 cut on a character boundary (TruncUTF8). The GLSB
// domain's field is 256 bytes (at most 255: a domain name is at most 253, so
// it is never cut); every other name field is 64 bytes (at most 63).
const (
	EventNameSize       = 64
	EventNameMax        = 63
	EventDomainNameSize = 256
	EventDomainNameMax  = 255
	EventViewOff        = 336 // every type: the view's name (empty for type 6)
	EventDomainOff      = 400 // types 1, 2, 7: the GLSB domain's own name (the query may be an alias)
	EventName1Off       = 656 // types 1, 2: resource pool; type 8: rate limit rule
	EventName2Off       = 720 // types 1, 2: topology rule
	EventName3Off       = 784 // type 2: target (service IP:port, record value)
	EventLenCommon      = EventViewOff + EventNameSize
)

// EventNameFieldSize is the size of the name field at data offset off.
func EventNameFieldSize(off int) int {
	if off == EventDomainOff {
		return EventDomainNameSize
	}
	return EventNameSize
}

// EventLen is the data length (st_event.len) the plugin writes for an
// event type: through the last name field the type carries.
func EventLen(eventType uint16) uint16 {
	switch eventType {
	case 1:
		return EventName2Off + EventNameSize
	case 2:
		return EventName3Off + EventNameSize
	case 7:
		return EventDomainOff + EventDomainNameSize
	case 8:
		return EventName1Off + EventNameSize
	case 9: // its own layout to the end of data: candidate pool list at 1104..1360 (EventSchedPoolsOff)
		return EventSchedPoolsOff + EventSchedPoolsSize
	case 10: // not scheduled (7.1, 52): view at 336, GLSB domain at 400..656
		return EventDomainOff + EventDomainNameSize
	}
	return EventLenCommon
}

// Name returns the name field at data offset off ("" when the event's len
// does not cover it).
func (e *STEvent) Name(off int) string {
	n := EventNameFieldSize(off)
	if off < 0 || off+n > len(e.Data) || int(e.Len) < off+n {
		return ""
	}
	b := e.Data[off : off+n]
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// TruncUTF8 cuts s to at most max bytes without splitting a UTF-8
// character (clxg_utf8_cut): it stops at an embedded NUL; when longer than
// max it backs up over continuation bytes (10xxxxxx).
func TruncUTF8(s string, max int) string {
	if i := strings.IndexByte(s, 0); i >= 0 {
		s = s[:i]
	}
	if len(s) <= max {
		return s
	}
	n := max
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

// Command types (8.1).
const (
	// CmdUnlockIP ends the entry ban (automatic ban) of an address or
	// network entry on this node; arguments EncodeUnlockArgs. It does not
	// touch the lists: a manual ban is removed from sec.snap's IP_LISTS.
	CmdUnlockIP uint16 = 1
	// 2..6 are not used (11-25): the lists and the manual ban are
	// sec.snap's IP_LISTS (SecParams.IPLists); the plugin answers
	// CmdBadArgs to any type it does not know.
	CmdFlushCache    uint16 = 7
	CmdClearCounters uint16 = 8
)

// CmdIPArgsSize is the argument size of type 1 (04 8.1).
const CmdIPArgsSize = 24

// Flags of CmdUnlockIP (args[2], 11-25); independent of each other.
const (
	// CmdUnlockClearViolations clears the entry's violation count (and,
	// with CmdUnlockCascade, the counts of the network's address entries).
	// The page's "清零违规计数", ticked by default.
	CmdUnlockClearViolations uint8 = 1 << 0
	// CmdUnlockCascade: for a network entry, also ends the entry bans of
	// its address entries. The page's "连带解除网段下的地址", unticked by
	// default; ignored for an address.
	CmdUnlockCascade uint8 = 1 << 1
)

// EncodeUnlockArgs builds the 24 arguments of CmdUnlockIP with the two
// options of the page's unlock dialog (需求 04 在线 IP 23): family, prefix
// length (32/128 for an address, the mask length for a network), flags, the
// address masked to the prefix (IPv4 as ::ffff:a.b.c.d), 4 reserved bytes
// (0). An IPv4-mapped IPv6 prefix is taken as IPv4.
func EncodeUnlockArgs(p netip.Prefix, clearViolations, cascade bool) ([]byte, error) {
	if !p.IsValid() || p.Addr().Zone() != "" {
		return nil, fmt.Errorf("ip command: invalid prefix %v", p)
	}
	a, bits := p.Addr(), p.Bits()
	if a.Is4In6() {
		if bits < 96 {
			return nil, fmt.Errorf("ip command: IPv4-mapped prefix %v shorter than /96", p)
		}
		a, bits = a.Unmap(), bits-96
	}
	if bits == 0 {
		return nil, fmt.Errorf("ip command: prefix length 0")
	}
	m, err := a.Prefix(bits)
	if err != nil {
		return nil, err
	}
	b := make([]byte, CmdIPArgsSize)
	b[0] = 6
	if a.Is4() {
		b[0] = 4
	}
	b[1] = uint8(bits)
	if clearViolations {
		b[2] |= CmdUnlockClearViolations
	}
	if cascade {
		b[2] |= CmdUnlockCascade
	}
	a16 := m.Addr().As16()
	copy(b[4:20], a16[:])
	return b, nil
}

type STFileVer struct {
	LoadedVersion uint64
	LastError     uint32
	_             uint32
}

type STStatus struct {
	Seq                uint32
	DomainHashSeed     uint32
	PluginVersion      [32]byte
	StartedAtMs        uint64
	HeartbeatMs        uint64
	Files              [6]STFileVer
	SupportedMajorMin  [6]uint16
	SupportedMajorMax  [6]uint16
	Degraded           uint32
	_                  uint32
	HealthLastUpdateMs uint64
	CmdDoneID          uint64
	CmdLastResult      uint32
	_                  uint32
	// InstanceID (offset 208, format 3.0) tells which state.dat a progress
	// file belongs to: inodes are reused after a rebuild (04 8.4).
	InstanceID uint64
	_          [40]byte
}

// STOnline is one ONLINE entry (04 section 4). BanReason (3.1, 12-07):
// the reason that started the entry ban, its number in 05_sec.md 4.4 (0..15,
// the bit index of the type 4 event's reason); BanReasonNone when there is
// none or it ended. Read it only while OnlineAutoBan is set and BanUntilMs is
// in the future; in files of minor 0 the byte is padding and reads 0.
type STOnline struct {
	Seq             uint32
	Flags           uint32
	Addr            [16]byte
	Family          uint8
	PrefixLen       uint8
	BanMode         uint8
	BanReason       uint8
	QosLimit        uint32
	BanUntilMs      uint64
	FirstSeenMs     uint64
	LastSeenMs      uint64
	Parent          uint32
	Children        uint32
	Region          [4]uint32
	ISP             uint32
	ASN             uint32
	CurConcurrency  int64
	TotalQueries    uint64
	AuthAnswers     uint64
	ErrResponses    uint64
	DeniedQueries   uint64
	DenyReasons     uint32
	Violations      uint32
	WindowStartMs   uint64
	WinRequests     uint32
	WinUntrust      uint32
	WinAbnormalType uint32
	WinRD0          uint32
	WinServfail     uint32
	WinLowTTL       uint32
	_               [4]uint32
	_               [328]byte // 7.0: Day and DayQueries moved to STGrayDay (04 7.6)
}

// STGrayDay is one GRAY_DAY entry (04 7.6, state.dat 7.0): the gray daily
// limit count of an address or network, independent of the ONLINE entry.
// The key is {Family, PrefixLen, Addr}; a local day's count starts at 0
// when Day changes.
type STGrayDay struct {
	Seq        uint32
	Flags      uint32 // STFlagInUse, STFlagTombstone
	Addr       [16]byte
	Family     uint8
	PrefixLen  uint8
	_          [2]byte
	Day        uint32 // local YYYYMMDD that Queries counts
	Queries    uint64 // requests on that local day
	LastSeenMs uint64
}

type STDomain struct {
	Seq           uint32
	Flags         uint32
	NameHash      uint64
	ActiveClients int64
	Requests      uint64
	Denied        uint64
	ErrResponses  uint64
	V4Requests    uint64
	V6Requests    uint64
	FirstSeenMs   uint64
	LastSeenMs    uint64
	WinNo         uint32
	WinRequests   uint32
	NameLen       uint8
	Labels        uint8
	_             [6]byte
	Name          [255]byte
	_             [1]byte
}

type STTunClient struct {
	Seq           uint32
	Flags         uint32
	Addr          [16]byte
	Family        uint8
	_             [3]byte
	WinNo         uint32
	SigHits       uint32
	AbnormalNames uint32
	QdStartWin    uint32
	QdTotal       uint32
	QdHits        uint32
	_             uint32
	HitUntilMs    [3]uint64
	LastSeenMs    uint64
}

type STTunZone struct {
	Seq             uint32
	Flags           uint32
	NameHash        uint64
	NameLen         uint8
	_               [7]byte
	Name            [256]byte
	CdStartWin      uint32
	CdTotal         uint32
	CdCounts        [36]uint32
	SrStartWin      uint32
	SrResponses     uint32
	SrQueryBytes    uint64
	SrResponseBytes uint64
	ScWin           uint32
	ScNames         uint32
	ScLenSum        uint64
	ScEstimate      uint32
	_               uint32
	ScHLL           [1024]byte
	LtStartWin      uint32
	LtTotal         uint32
	LtLow           uint32
	_               uint32
	HitUntilMs      [4]uint64
	LastSeenMs      uint64
}

type STCacheTarget struct {
	Kind     uint8
	_        [3]byte
	TargetID uint32
}

type STCache struct {
	Seq       uint32
	Flags     uint32
	NameID    uint32
	RRType    uint16
	Family    uint8
	PrefixLen uint8
	Net       [16]byte
	DomainID  uint32
	ConfigGen uint32
	PoolID    uint32
	Count     uint8
	_         [3]byte
	ExpireMs  uint64
	Targets   [20]STCacheTarget
}

type STGlsbStat struct {
	Seq                uint32
	Flags              uint32
	DomainID           uint32
	PoolID             uint32
	TargetKind         uint8
	_                  [3]byte
	TargetID           uint32
	Selected           uint64
	SelectedDegraded   uint64
	CacheHits          uint64
	SchedFailNodata    uint64
	FallbackUsed       uint64
	LocalResolve       uint64
	Dropped            uint64
	FailRcodeRewritten uint64
}

// STRateStat is one RATE_STATS row: the counters of one rate limit rule.
type STRateStat struct {
	Seq        uint32
	Flags      uint32
	RuleID     uint32
	_          uint32
	Matched    uint64
	Over       uint64
	Denied     uint64
	LastOverMs uint64
	GoneMs     uint64
	_          uint64
}

// STViewCounter is one view's counters and name as Counters() returns them
// (the sums over the COUNTERS shards of state.dat 6.0 and the name from the
// shared header). On disk the name is in STCountersHeader and the three
// counters are STViewCounts in each STCounterShard.
type STViewCounter struct {
	Name         [64]byte
	Queries      uint64
	Denied       uint64
	ErrResponses uint64
}

// STViewName is one registered view name in the COUNTERS shared header.
type STViewName struct {
	Name [64]byte
}

// STViewCounts are one view's hot counters in one COUNTERS shard.
type STViewCounts struct {
	Queries      uint64
	Denied       uint64
	ErrResponses uint64
}

// STCountersHeader is the shared start of section 6 COUNTERS (04 7.3,
// state.dat 6.0): view_count, the internal error counters and the view names,
// common to all shards.
type STCountersHeader struct {
	ViewCount uint32
	_         uint32
	Internal  [32]uint64
	Views     [STMaxViews]STViewName
}

// STCounterShard is one per-core shard of section 6: the hot counters only.
type STCounterShard struct {
	TotalQueries uint64
	Denied       uint64
	ErrResponses uint64
	NewV4        uint64
	NewV6        uint64
	ByQtype      [256]uint64
	Views        [STMaxViews]STViewCounts
}

// STViewRec is one VIEW_REC row (04_state_file.md 7.5): the recursion
// scheduling counters of the COUNTERS view with the same index, summed over
// the VIEW_REC shards by StateFile.ViewRec.
type STViewRec struct {
	Handled       uint64
	Rewritten     uint64
	DnssecSkipped uint64
	OutsideWindow uint64
}

// STViewRecShard is one per-core shard of section 12 VIEW_REC (6.0): one
// row per COUNTERS view index, same order as the shared view names.
type STViewRecShard struct {
	Rows [STMaxViews]STViewRec
}

// STCounters is what StateFile.Counters returns: the COUNTERS header and
// the sums of every shard's counters. The sum is not a snapshot (04 7.3).
type STCounters struct {
	TotalQueries uint64
	Denied       uint64
	ErrResponses uint64
	NewV4        uint64
	NewV6        uint64
	ByQtype      [256]uint64
	Internal     [32]uint64
	ViewCount    uint32
	_            uint32
	Views        [STMaxViews]STViewCounter
}

type STCmd struct {
	ID         uint64
	Type       uint16
	Len        uint16
	_          uint32
	DeadlineMs uint64 // CLOCK_REALTIME ms; the plugin does not run the command after it (result CmdExpired); 0 = none
	Args       [232]byte
}

// Command results (04_state_file.md 8.1).
const (
	CmdOK      uint32 = 0
	CmdBadArgs uint32 = 1
	CmdFull    uint32 = 2
	CmdExpired uint32 = 3
)

// CmdArgsMax is the largest command argument size.
const CmdArgsMax = 232

type STEvent struct {
	Seq      uint64
	TimeMs   uint64
	Type     uint16
	Len      uint16
	Family   uint8
	_        [3]byte
	Client   [16]byte
	DomainID uint32
	RuleID   uint32
	Data     [1360]byte // 1104 in 5.0..7.2, 848 in 2.0..4.0, 656 in 1.3, 464 before
}

type STEventCommon struct {
	Qtype     uint16
	EcsFamily uint8
	EcsPrefix uint8
	QnameLen  uint8
	ViewIndex uint8
	_         uint16
	EcsAddr   [16]byte
	Qname     [248]byte
}

// Scheduling change (event type 9, state.dat 5.0, 04_state_file.md 8.3
// "type 9", plan 22 2.3, plan 46). The common part (data[0..272)) is the
// one of every type: its query-name field is the actual query name (an alias
// when queried through one). The fixed fields follow at 272, the names at
// 336 (view), 400 (pool), 464 (pool rule), 528 (member rule), each 64 bytes,
// the candidate list at 592 (256 bytes), the GLSB domain's own name at
// 848 (256 bytes, wire format) and the candidate pool list at 1104 (256
// bytes, 7.3): len 1360. data[328] (former via_alias) is reserved, written
// 0; data[329] pool_written (u8), data[330..331] pool_total (u16),
// data[332..335] reserved, written 0.
const (
	EventTypeSchedChange uint16 = 9

	EventSchedKindOff        = 272 // 1 initial, 2 change, 3 back after switching
	EventSchedKeyFamilyOff   = 273
	EventSchedKeyPrefixOff   = 274
	EventSchedCandWrittenOff = 275
	EventSchedChangedOff     = 276 // u32, EventSchedChanged* bits
	EventSchedSwitchesOff    = 280 // u32
	EventSchedBeforePoolOff  = 284 // u32
	EventSchedAfterPoolOff   = 288 // u32
	EventSchedPoolRuleOff    = 292 // u32 (part of the key)
	EventSchedBeforeOff      = 296 // result, level, alg, flags
	EventSchedAfterOff       = 300 // result, level, alg, flags
	EventSchedCandTotalOff   = 304 // u16
	EventSchedBeforeWhyOff   = 306
	EventSchedAfterWhyOff    = 307
	EventSchedKeySubnetOff   = 308 // 16 bytes, IPv4 as ::ffff:a.b.c.d
	EventSchedHeldSOff       = 324 // u32
	// data[328] was via_alias (retired in 5.0): reserved, written 0
	EventSchedPoolNameOff    = 400 // 64 bytes (not the 256-byte domain field of types 1, 2, 7)
	EventSchedPoolRuleName   = 464
	EventSchedMemberRuleName = 528
	EventSchedCandsOff       = 592
	EventSchedCandsSize      = 256
	EventSchedGlsbDomainOff  = 848 // the GLSB domain's own name, wire format
	EventSchedGlsbDomainSize = 256
	EventSchedPoolWrittenOff = 329  // u8, 7.3: candidate pool names written
	EventSchedPoolTotalOff   = 330  // u16, 7.3: candidate pools in total
	EventSchedPoolsOff       = 1104 // 7.3: candidate pool list, 256 bytes
	EventSchedPoolsSize      = 256
)

// Not-scheduled event (type 10, state.dat 7.1, 52_not_glsb_reason_event.md).
// The common part (data[0..272)) is the one of every type; the fixed fields
// follow at 272, the view name at 336 and the GLSB domain's own name at 400
// (256 bytes, UTF-8 text like types 1, 2, 7): len 656.
const (
	EventTypeNotSched uint16 = 10

	EventNotSchedReasonOff = 272 // u8, EventNotSchedReason*
	EventNotSchedFlagsOff  = 273 // u8, reserved, written 0
	EventNotSchedMergedOff = 276 // u32, occurrences the event stands for (1 based)
)

// Reasons of a type 10 event (data[272]).
const (
	NotSchedDisabled      uint8 = 1 // the domain is disabled (in glsb.snap DISABLED_NAME_INDEX)
	NotSchedGlobalOff     uint8 = 2 // smart_enable = 0 / CLXG_WHY_DISABLED
	NotSchedSecurity      uint8 = 3 // handled by the security module before GLSB
	NotSchedOutsideWindow uint8 = 4 // CLXG_WHY_OUTSIDE_WINDOW
	NotSchedLocalResolve  uint8 = 5 // CLXG_WHY_LOCAL_RESOLVE
	NotSchedBadMode       uint8 = 6 // CLXG_WHY_BAD_MODE
	NotSchedNoMemory      uint8 = 7 // CLXG_WHY_NO_MEMORY
)

// NotSchedEvent is the decoded type 10 event.
type NotSchedEvent struct {
	QName      string // the actual query name (an alias when queried through one)
	GlsbDomain string // the GLSB domain's own name (empty when unknown, e.g. a disabled alias)
	Reason     uint8
	Flags      uint8
	Merged     uint32 // occurrences this event stands for, at least 1
	View       string
}

// NotSched decodes a type 10 event; ok is false for another type.
func (e *STEvent) NotSched() (n NotSchedEvent, ok bool) {
	if e.Type != EventTypeNotSched {
		return n, false
	}
	d := e.Data[:]
	ln := int(d[4])
	if ln > 248 {
		ln = 248
	}
	n.QName = WireToText(d[24 : 24+ln])
	n.GlsbDomain = eventField(e, EventDomainOff, EventDomainNameSize)
	n.Reason = d[EventNotSchedReasonOff]
	n.Flags = d[EventNotSchedFlagsOff]
	n.Merged = binary.LittleEndian.Uint32(d[EventNotSchedMergedOff:])
	if n.Merged == 0 {
		n.Merged = 1
	}
	n.View = eventField(e, EventViewOff, EventNameSize)
	return n, true
}

// Event kinds of type 9 (data[272]).
const (
	EventSchedInitial uint8 = 1
	EventSchedChange  uint8 = 2
	EventSchedBack    uint8 = 3
)

// Decision flags of type 9 (data[299], data[303]).
const (
	EventSchedFlagStale        uint8 = 1 << 0 // a member of the compared set has expired health
	EventSchedFlagFallbackPool uint8 = 1 << 1
	EventSchedFlagRandom       uint8 = 1 << 2 // dynamic load took the random half (not compared)
)

// "changed" bits of type 9 (data[276]).
const (
	EventSchedChangedResult uint32 = 1 << 0 // result or why
	EventSchedChangedPool   uint32 = 1 << 1 // pool or the fallback pool flag
	// bit 2 not used: the topology rules are part of the key
	EventSchedChangedLevel  uint32 = 1 << 3 // level or algorithm
	EventSchedChangedSet    uint32 = 1 << 4 // targets / candidates
	EventSchedChangedStale  uint32 = 1 << 5
	EventSchedChangedSnap   uint32 = 1 << 6 // glsb.snap version changed in between
	EventSchedChangedHealth uint32 = 1 << 7 // health.tbl updated in between
)

// SchedDecision is one side (before / after) of a type 9 event.
type SchedDecision struct {
	Result, Level, Alg, Flags, Why uint8
	PoolID                         uint32
}

// SchedChange is the decoded type 9 event.
type SchedChange struct {
	QName         string // the actual query name (the common qname field; an alias if queried through one)
	GlsbDomain    string // the GLSB domain's own name (at 848)
	Kind          uint8
	KeySubnet     netip.Prefix
	Changed       uint32
	Switches      uint32
	PoolRuleID    uint32
	MemberRuleID  uint32 // st_event.rule_id
	Before, After SchedDecision
	HeldS         uint32
	CandTotal     uint16
	CandWritten   uint8
	View          string
	Pool          string
	PoolRule      string
	MemberRule    string
	Candidates    []string // in the order written (ascending member stable id)
	PoolWritten   uint8    // 7.3: candidate pool names written
	PoolTotal     uint16   // 7.3: candidate pools in total
	Pools         []string // 7.3: candidate pool names written (ascending pool stable id)
}

func eventField(e *STEvent, off, size int) string {
	if int(e.Len) < off+size {
		return ""
	}
	b := e.Data[off : off+size]
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// SchedChange decodes a type 9 event; ok is false for another type.
func (e *STEvent) SchedChange() (c SchedChange, ok bool) {
	if e.Type != EventTypeSchedChange {
		return c, false
	}
	le := binary.LittleEndian
	d := e.Data[:]
	n := int(d[4])
	if n > 248 {
		n = 248
	}
	c.QName = WireToText(d[24 : 24+n])
	c.GlsbDomain = WireToText([]byte(eventField(e, EventSchedGlsbDomainOff, EventSchedGlsbDomainSize)))
	c.Kind = d[EventSchedKindOff]
	var a16 [16]byte
	copy(a16[:], d[EventSchedKeySubnetOff:EventSchedKeySubnetOff+16])
	a := netip.AddrFrom16(a16)
	if d[EventSchedKeyFamilyOff] == 4 {
		a = a.Unmap()
	}
	if p, err := a.Prefix(int(d[EventSchedKeyPrefixOff])); err == nil {
		c.KeySubnet = p
	}
	c.Changed = le.Uint32(d[EventSchedChangedOff:])
	c.Switches = le.Uint32(d[EventSchedSwitchesOff:])
	c.PoolRuleID = le.Uint32(d[EventSchedPoolRuleOff:])
	c.MemberRuleID = e.RuleID
	c.Before = SchedDecision{d[EventSchedBeforeOff], d[EventSchedBeforeOff+1], d[EventSchedBeforeOff+2],
		d[EventSchedBeforeOff+3], d[EventSchedBeforeWhyOff], le.Uint32(d[EventSchedBeforePoolOff:])}
	c.After = SchedDecision{d[EventSchedAfterOff], d[EventSchedAfterOff+1], d[EventSchedAfterOff+2],
		d[EventSchedAfterOff+3], d[EventSchedAfterWhyOff], le.Uint32(d[EventSchedAfterPoolOff:])}
	c.HeldS = le.Uint32(d[EventSchedHeldSOff:])
	c.CandTotal = le.Uint16(d[EventSchedCandTotalOff:])
	c.CandWritten = d[EventSchedCandWrittenOff]
	c.View = eventField(e, EventViewOff, EventNameSize)
	c.Pool = eventField(e, EventSchedPoolNameOff, EventNameSize)
	c.PoolRule = eventField(e, EventSchedPoolRuleName, EventNameSize)
	c.MemberRule = eventField(e, EventSchedMemberRuleName, EventNameSize)
	if s := eventField(e, EventSchedCandsOff, EventSchedCandsSize); s != "" {
		c.Candidates = strings.Split(s, ", ")
	}
	if int(e.Len) >= EventSchedPoolsOff+EventSchedPoolsSize {
		c.PoolTotal = le.Uint16(d[EventSchedPoolTotalOff:])
		c.PoolWritten = d[EventSchedPoolWrittenOff]
		if s := eventField(e, EventSchedPoolsOff, EventSchedPoolsSize); s != "" {
			c.Pools = strings.Split(s, ", ")
		}
	}
	return c, true
}

// WireToText turns an uncompressed lower-case wire name into dotted text
// without the final dot ("" for the root or a damaged name).
func WireToText(w []byte) string {
	var sb strings.Builder
	for i := 0; i < len(w); {
		l := int(w[i])
		if l == 0 || i+1+l > len(w) {
			break
		}
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		sb.Write(w[i+1 : i+1+l])
		i += 1 + l
	}
	return sb.String()
}

// SchedKeySubnet is the client network of a type 9 key (04 8.3): the
// address scheduling used (the ECS address when it was used, else the
// packet source) masked to min(ecsPrefix, /24 for IPv4, /56 for IPv6);
// ecsPrefix < 0 means the query had no ECS (or it was not used). It does
// not depend on the security module's online aggregation prefixes.
func SchedKeySubnet(addr netip.Addr, ecsPrefix int) netip.Prefix {
	addr = addr.Unmap()
	limit := 56
	if addr.Is4() {
		limit = 24
	}
	if ecsPrefix >= 0 && ecsPrefix < limit {
		limit = ecsPrefix
	}
	p, err := addr.Prefix(limit)
	if err != nil {
		return netip.Prefix{}
	}
	return p
}
