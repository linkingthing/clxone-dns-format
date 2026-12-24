//go:build unix

package format

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// StateFile is the agent's view of state.dat (04_state_file.md 1.2, 1.4).
// Everything is read-only except the command ring, which the agent alone
// produces (8.1). Entries are copied under their seqlock; an entry that
// stays inconsistent for ReadRetry attempts is skipped.
type StateFile struct {
	mem       []byte
	Header    *Header
	sections  map[uint32]Section
	ReadRetry int
	readOnly  bool
}

// ErrBusy means an entry could not be read consistently; skip it.
var ErrBusy = errors.New("entry changing, skipped")

// ErrReadOnly means the handle was opened with OpenStateReadOnly.
var ErrReadOnly = errors.New("state file opened read-only")

// ErrRingFull means the plugin has not consumed enough commands (8.1).
var ErrRingFull = errors.New("command ring full")

// pushMu keeps the ring single-producer (8.1) across every StateFile of
// the process: packages of the agent push through handles of their own.
var pushMu sync.Mutex

// OpenState maps path. The mapping is read-write because of the command
// ring; nothing else is written.
func OpenState(path string) (*StateFile, error) {
	return openState(path, false)
}

// OpenStateReadOnly opens and maps path read-only, for readers that only
// follow the event ring (clxone-dns-log, 04 section 8.2) and need nothing
// more than read permission. PushCmd on such a handle returns ErrReadOnly.
func OpenStateReadOnly(path string) (*StateFile, error) {
	return openState(path, true)
}

func openState(path string, readOnly bool) (*StateFile, error) {
	flag, prot := os.O_RDWR, syscall.PROT_READ|syscall.PROT_WRITE
	if readOnly {
		flag, prot = os.O_RDONLY, syscall.PROT_READ
	}
	f, err := os.OpenFile(path, flag, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	n, err := mmapLen(st.Size(), maxMmapSize)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	mem, err := syscall.Mmap(int(f.Fd()), 0, n, prot, syscall.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("mmap %s: %w", path, err)
	}
	s, err := newStateFile(mem)
	if err != nil {
		syscall.Munmap(mem)
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	s.readOnly = readOnly
	return s, nil
}

// maxMmapSize is the largest file size an int can hold on this platform;
// syscall.Mmap takes an int length, so a larger file cannot be mapped.
var maxMmapSize = int64(^uint(0) >> 1)

// mmapLen converts a file size into a mapping length, rejecting negative
// values and sizes past maxInt.
func mmapLen(size, maxInt int64) (int, error) {
	if size < 0 || size > maxInt {
		return 0, fmt.Errorf("file size %d cannot be mapped", size)
	}
	return int(size), nil
}

func newStateFile(mem []byte) (*StateFile, error) {
	f, err := Parse(mem, func(m uint16) bool { return m == StateFormatMajor })
	if err != nil {
		return nil, err
	}
	if f.Header.FileType != FileState {
		return nil, fmt.Errorf("file type %d, want state", f.Header.FileType)
	}
	s := &StateFile{mem: mem, Header: f.Header, sections: map[uint32]Section{}, ReadRetry: 8}
	for _, sec := range f.Sections {
		s.sections[sec.ID] = sec
	}
	want := []struct {
		id     uint32
		stride uint32
		size   int
	}{
		{STSectionStatus, 0, SizeSTStatus},
		{STSectionOnline, SizeSTOnline, 0}, {STSectionDomains, SizeSTDomain, 0}, {STSectionCache, SizeSTCache, 0},
		{STSectionGlsbStats, SizeSTGlsbStat, 0}, {STSectionCmdRing, SizeSTCmd, 0}, {STSectionEventRing, SizeSTEvent, 0},
		{STSectionTunnelClients, SizeSTTunClient, 0}, {STSectionTunnelZones, SizeSTTunZone, 0},
		{STSectionSecEventRing, SizeSTEvent, 0}, {STSectionSchedEventRing, SizeSTEvent, 0},
		{STSectionGrayDay, SizeSTGrayDay, 0},
	}
	for _, w := range want {
		sec, ok := s.sections[w.id]
		switch {
		case !ok:
			return nil, fmt.Errorf("section %d missing", w.id)
		case w.stride == 0 && sec.Size < uint64(w.size):
			return nil, fmt.Errorf("section %d short", w.id)
		case w.stride != 0 && (sec.Stride != w.stride || sec.Count == 0):
			return nil, fmt.Errorf("section %d: stride %d count %d", w.id, sec.Stride, sec.Count)
		}
	}
	if sec := s.sections[STSectionGrayDay]; sec.Count&(sec.Count-1) != 0 {
		return nil, fmt.Errorf("section %d: count %d not a power of two", STSectionGrayDay, sec.Count)
	}
	if sec, ok := s.sections[STSectionRateStats]; ok && (sec.Stride != SizeSTRateStat || sec.Off%8 != 0 ||
		sec.Size < uint64(sec.Stride)*uint64(sec.Count)) {
		return nil, fmt.Errorf("section %d: stride %d count %d", STSectionRateStats, sec.Stride, sec.Count)
	}
	csec, ok := s.sections[STSectionCounters]
	if !ok {
		return nil, fmt.Errorf("section %d missing", STSectionCounters)
	}
	if csec.Off%8 != 0 || csec.Stride != SizeSTCounterShard || !validShards(csec.Count) ||
		csec.Size < uint64(SizeSTCountersHeader)+uint64(csec.Stride)*uint64(csec.Count) {
		return nil, fmt.Errorf("section %d: stride %d count %d", STSectionCounters, csec.Stride, csec.Count)
	}
	if sec, ok := s.sections[STSectionViewRec]; ok && (sec.Stride != SizeSTViewRecShard || sec.Off%8 != 0 ||
		sec.Count != csec.Count || sec.Size < uint64(sec.Stride)*uint64(sec.Count)) {
		return nil, fmt.Errorf("section %d: stride %d count %d", STSectionViewRec, sec.Stride, sec.Count)
	}
	for _, id := range []uint32{STSectionCmdRing, STSectionEventRing, STSectionSecEventRing, STSectionSchedEventRing} {
		sec := s.sections[id]
		if sec.Size < STRingHeaderSize+uint64(sec.Stride)*uint64(sec.Count) || sec.Off%8 != 0 {
			return nil, fmt.Errorf("ring %d too small", id)
		}
	}
	return s, nil
}

// Close unmaps the file.
func (s *StateFile) Close() error { return syscall.Munmap(s.mem) }

// validShards: a shard count is a power of two in [1, STMaxShards] (04 7.3).
func validShards(n uint32) bool {
	return n >= 1 && n <= STMaxShards && n&(n-1) == 0
}

// Slots returns the number of slots (or ring entries) of a section.
func (s *StateFile) Slots(id uint32) uint32 { return s.sections[id].Count }

func (s *StateFile) u32(off uint64) *uint32 { return (*uint32)(unsafe.Pointer(&s.mem[off])) }
func (s *StateFile) u64(off uint64) *uint64 { return (*uint64)(unsafe.Pointer(&s.mem[off])) }

// stateBufPool reuses the scratch buffers of copySeq callers.
var stateBufPool = sync.Pool{New: func() any {
	b := make([]byte, SizeSTTunZone)
	return &b
}}

// copySeqBuf copies len(buf) bytes at off, whose first word is a u32
// seqlock, into buf; it succeeds only when the counter is even and unchanged.
func (s *StateFile) copySeqBuf(off uint64, buf []byte) error {
	seq := s.u32(off)
	for i := 0; i <= s.ReadRetry; i++ {
		s1 := atomic.LoadUint32(seq)
		if s1&1 != 0 {
			continue
		}
		copy(buf, s.mem[off:off+uint64(len(buf))])
		if atomic.LoadUint32(seq) == s1 {
			return nil
		}
	}
	return ErrBusy
}

// copySeq copies size bytes at off under the seqlock into out (binary.Read
// layout), reusing a scratch buffer.
func (s *StateFile) copySeq(off uint64, size int, out any) error {
	bp := stateBufPool.Get().(*[]byte)
	if cap(*bp) < size {
		*bp = make([]byte, size)
	}
	b := (*bp)[:size]
	err := s.copySeqBuf(off, b)
	if err == nil {
		err = binary.Read(bytes.NewReader(b), binary.LittleEndian, out)
	}
	stateBufPool.Put(bp)
	return err
}

func (s *StateFile) entry(id uint32, i uint32, size int, out any) error {
	sec := s.sections[id]
	if i >= sec.Count {
		return fmt.Errorf("slot %d out of range (%d)", i, sec.Count)
	}
	return s.copySeq(sec.Off+uint64(i)*uint64(sec.Stride), size, out)
}

// decodeStatus decodes STStatus from a copied STATUS image (04 7.1).
func decodeStatus(b []byte) STStatus {
	le := binary.LittleEndian
	var v STStatus
	v.Seq = le.Uint32(b[0:])
	v.DomainHashSeed = le.Uint32(b[4:])
	copy(v.PluginVersion[:], b[8:40])
	v.StartedAtMs = le.Uint64(b[40:])
	v.HeartbeatMs = le.Uint64(b[48:])
	for i := range v.Files {
		o := 56 + i*16
		v.Files[i].LoadedVersion = le.Uint64(b[o:])
		v.Files[i].LastError = le.Uint32(b[o+8:])
	}
	for i := range v.SupportedMajorMin {
		v.SupportedMajorMin[i] = le.Uint16(b[152+2*i:])
		v.SupportedMajorMax[i] = le.Uint16(b[164+2*i:])
	}
	v.Degraded = le.Uint32(b[176:])
	v.HealthLastUpdateMs = le.Uint64(b[184:])
	v.CmdDoneID = le.Uint64(b[192:])
	v.CmdLastResult = le.Uint32(b[200:])
	v.InstanceID = le.Uint64(b[208:])
	return v
}

// Status copies STATUS under its seqlock.
func (s *StateFile) Status() (STStatus, error) {
	var buf [SizeSTStatus]byte
	if err := s.copySeqBuf(s.sections[STSectionStatus].Off, buf[:]); err != nil {
		return STStatus{}, err
	}
	return decodeStatus(buf[:]), nil
}

// Counters reads COUNTERS (04 7.3, state.dat 6.0): the shared header
// (names, view_count, internal) and the sums of the per-core shards. They
// are plain atomic counters without a seqlock; each field is current, the
// sum of the shards is not a snapshot taken at one moment.
func (s *StateFile) Counters() (STCounters, error) {
	var v STCounters
	sec := s.sections[STSectionCounters]
	le := binary.LittleEndian
	hdr := s.mem[sec.Off : sec.Off+SizeSTCountersHeader]
	v.ViewCount = le.Uint32(hdr[0:])
	for i := range v.Internal {
		v.Internal[i] = le.Uint64(hdr[8+8*i:])
	}
	for i := range v.Views {
		o := 264 + i*64 // STCountersHeader.Views: 64-byte names
		copy(v.Views[i].Name[:], hdr[o:o+64])
	}
	for k := uint32(0); k < sec.Count; k++ {
		sh := s.mem[sec.Off+SizeSTCountersHeader+uint64(k)*SizeSTCounterShard:]
		v.TotalQueries += le.Uint64(sh[0:])
		v.Denied += le.Uint64(sh[8:])
		v.ErrResponses += le.Uint64(sh[16:])
		v.NewV4 += le.Uint64(sh[24:])
		v.NewV6 += le.Uint64(sh[32:])
		for i := range v.ByQtype { // ByQtype at 40, 256 u64
			v.ByQtype[i] += le.Uint64(sh[40+8*i:])
		}
		for i := range v.Views { // Views at 2088, 64 x 24 bytes
			o := 2088 + i*24
			v.Views[i].Queries += le.Uint64(sh[o:])
			v.Views[i].Denied += le.Uint64(sh[o+8:])
			v.Views[i].ErrResponses += le.Uint64(sh[o+16:])
		}
	}
	return v, nil
}

// HasViewRec tells whether the file has VIEW_REC (format 1.2).
func (s *StateFile) HasViewRec() bool {
	_, ok := s.sections[STSectionViewRec]
	return ok
}

// ViewRec reads the VIEW_REC row of COUNTERS view index i, summing it over
// the per-core shards; each counter atomically (no seqlock, like COUNTERS),
// so the sum is not a snapshot. ok is false without the section.
func (s *StateFile) ViewRec(i uint32) (v STViewRec, ok bool) {
	sec, has := s.sections[STSectionViewRec]
	if !has || i >= STMaxViews {
		return v, false
	}
	for k := uint32(0); k < sec.Count; k++ {
		off := sec.Off + uint64(k)*SizeSTViewRecShard + uint64(i)*SizeSTViewRec
		v.Handled += atomic.LoadUint64(s.u64(off))
		v.Rewritten += atomic.LoadUint64(s.u64(off + 8))
		v.DnssecSkipped += atomic.LoadUint64(s.u64(off + 16))
		v.OutsideWindow += atomic.LoadUint64(s.u64(off + 24))
	}
	return v, true
}

func (s *StateFile) Online(i uint32) (STOnline, error) {
	sec := s.sections[STSectionOnline]
	if i >= sec.Count {
		return STOnline{}, fmt.Errorf("slot %d out of range (%d)", i, sec.Count)
	}
	var buf [SizeSTOnline]byte
	if err := s.copySeqBuf(sec.Off+uint64(i)*uint64(sec.Stride), buf[:]); err != nil {
		return STOnline{}, err
	}
	return decodeOnline(buf[:]), nil
}

// decodeOnline reads a copied ONLINE slot by offset (04_state_file.md 4).
func decodeOnline(b []byte) (o STOnline) {
	le := binary.LittleEndian
	o.Seq = le.Uint32(b[0:])
	o.Flags = le.Uint32(b[4:])
	copy(o.Addr[:], b[8:24])
	o.Family, o.PrefixLen, o.BanMode, o.BanReason = b[24], b[25], b[26], b[27]
	o.QosLimit = le.Uint32(b[28:])
	o.BanUntilMs = le.Uint64(b[32:])
	o.FirstSeenMs = le.Uint64(b[40:])
	o.LastSeenMs = le.Uint64(b[48:])
	o.Parent = le.Uint32(b[56:])
	o.Children = le.Uint32(b[60:])
	for k := range o.Region {
		o.Region[k] = le.Uint32(b[64+4*k:])
	}
	o.ISP = le.Uint32(b[80:])
	o.ASN = le.Uint32(b[84:])
	o.CurConcurrency = int64(le.Uint64(b[88:]))
	o.TotalQueries = le.Uint64(b[96:])
	o.AuthAnswers = le.Uint64(b[104:])
	o.ErrResponses = le.Uint64(b[112:])
	o.DeniedQueries = le.Uint64(b[120:])
	o.DenyReasons = le.Uint32(b[128:])
	o.Violations = le.Uint32(b[132:])
	o.WindowStartMs = le.Uint64(b[136:])
	o.WinRequests = le.Uint32(b[144:])
	o.WinUntrust = le.Uint32(b[148:])
	o.WinAbnormalType = le.Uint32(b[152:])
	o.WinRD0 = le.Uint32(b[156:])
	o.WinServfail = le.Uint32(b[160:])
	o.WinLowTTL = le.Uint32(b[164:])
	return o
}

// GrayDay copies GRAY_DAY slot i under its seqlock (04 7.6, state.dat 7.0).
func (s *StateFile) GrayDay(i uint32) (STGrayDay, error) {
	sec := s.sections[STSectionGrayDay]
	if i >= sec.Count {
		return STGrayDay{}, fmt.Errorf("slot %d out of range (%d)", i, sec.Count)
	}
	var buf [SizeSTGrayDay]byte
	if err := s.copySeqBuf(sec.Off+uint64(i)*uint64(sec.Stride), buf[:]); err != nil {
		return STGrayDay{}, err
	}
	return decodeGrayDay(buf[:]), nil
}

// decodeGrayDay reads a copied GRAY_DAY slot by offset (04 7.6).
func decodeGrayDay(b []byte) (g STGrayDay) {
	le := binary.LittleEndian
	g.Seq = le.Uint32(b[0:])
	g.Flags = le.Uint32(b[4:])
	copy(g.Addr[:], b[8:24])
	g.Family, g.PrefixLen = b[24], b[25]
	g.Day = le.Uint32(b[28:])
	g.Queries = le.Uint64(b[32:])
	g.LastSeenMs = le.Uint64(b[40:])
	return g
}

// EachGrayDay calls fn for every in-use GRAY_DAY entry; entries that cannot
// be read consistently are skipped and counted in the return value.
func (s *StateFile) EachGrayDay(fn func(slot uint32, g *STGrayDay)) (skipped int) {
	sec := s.sections[STSectionGrayDay]
	var buf [SizeSTGrayDay]byte
	var g STGrayDay
	for i := uint32(0); i < sec.Count; i++ {
		if err := s.copySeqBuf(sec.Off+uint64(i)*uint64(sec.Stride), buf[:]); err != nil {
			skipped++
			continue
		}
		g = decodeGrayDay(buf[:])
		if g.Flags&STFlagInUse != 0 && g.Flags&STFlagTombstone == 0 {
			fn(i, &g)
		}
	}
	return skipped
}

func (s *StateFile) Domain(i uint32) (STDomain, error) {
	var v STDomain
	return v, s.entry(STSectionDomains, i, SizeSTDomain, &v)
}

// GlsbStat reads GLSB_STATS slot i: the key under its seqlock, the
// counters one by one atomically (glsbStat).
func (s *StateFile) GlsbStat(i uint32) (STGlsbStat, error) {
	sec := s.sections[STSectionGlsbStats]
	if i >= sec.Count {
		return STGlsbStat{}, fmt.Errorf("slot %d out of range (%d)", i, sec.Count)
	}
	return s.glsbStat(sec.Off + uint64(i)*uint64(sec.Stride))
}

func (s *StateFile) TunClient(i uint32) (STTunClient, error) {
	var v STTunClient
	return v, s.entry(STSectionTunnelClients, i, SizeSTTunClient, &v)
}

func (s *StateFile) TunZone(i uint32) (STTunZone, error) {
	var v STTunZone
	return v, s.entry(STSectionTunnelZones, i, SizeSTTunZone, &v)
}

// EachOnline calls fn for every in-use ONLINE entry; entries that cannot be
// read consistently are skipped and counted in the return value.
func (s *StateFile) EachOnline(fn func(slot uint32, o *STOnline)) (skipped int) {
	sec := s.sections[STSectionOnline]
	var buf [SizeSTOnline]byte
	var o STOnline
	for i := uint32(0); i < sec.Count; i++ {
		if err := s.copySeqBuf(sec.Off+uint64(i)*uint64(sec.Stride), buf[:]); err != nil {
			skipped++
			continue
		}
		o = decodeOnline(buf[:])
		if o.Flags&STFlagInUse != 0 {
			fn(i, &o)
		}
	}
	return skipped
}

// PushCmd appends a command (8.1). The entry is written in full, then head
// is advanced with a release store (Go atomics are sequentially consistent).
// deadline is when the plugin must stop considering it (zero: none): a
// caller that stops waiting at deadline knows a command not yet done will
// never run. Returns the command id.
func (s *StateFile) PushCmd(typ uint16, args []byte, deadline time.Time) (uint64, error) {
	if s.readOnly {
		return 0, ErrReadOnly
	}
	if len(args) > CmdArgsMax {
		return 0, fmt.Errorf("command args %d bytes, at most %d", len(args), CmdArgsMax)
	}
	pushMu.Lock()
	defer pushMu.Unlock()
	ring := s.sections[STSectionCmdRing]
	head := s.u64(ring.Off)
	done := s.u64(s.sections[STSectionStatus].Off + uint64(unsafe.Offsetof(STStatus{}.CmdDoneID)))
	id := atomic.LoadUint64(head)
	if id == 0 {
		id = 1 // a ring the plugin created starts at 1; 0 = never initialised
	}
	if id-atomic.LoadUint64(done) > uint64(ring.Count) {
		return 0, ErrRingFull
	}
	c := STCmd{ID: id, Type: typ, Len: uint16(len(args))}
	if !deadline.IsZero() {
		c.DeadlineMs = uint64(deadline.UnixMilli())
	}
	copy(c.Args[:], args)
	var buf bytes.Buffer
	binary.Write(&buf, binary.LittleEndian, &c)
	off := ring.Off + STRingHeaderSize + (id%uint64(ring.Count))*SizeSTCmd
	copy(s.mem[off:off+SizeSTCmd], buf.Bytes())
	atomic.StoreUint64(head, id+1)
	return id, nil
}

// CmdResult reports whether command id is done, and its result code.
func (s *StateFile) CmdResult(id uint64) (done bool, result uint32, err error) {
	st, err := s.Status()
	if err != nil {
		return false, 0, err
	}
	if st.CmdDoneID < id {
		return false, 0, nil
	}
	return true, st.CmdLastResult, nil
}

// InstanceID is STATUS.instance_id (format 3.0): the file a reader's progress
// belongs to (04 8.4).
func (s *StateFile) InstanceID() uint64 {
	st, err := s.Status()
	if err != nil {
		return 0
	}
	return st.InstanceID
}

// EventRingSection returns the section id of an event ring (RingSystem,
// RingSecurity, RingSchedule).
func EventRingSection(ring int) (uint32, error) {
	switch ring {
	case RingSystem:
		return STSectionEventRing, nil
	case RingSecurity:
		return STSectionSecEventRing, nil
	case RingSchedule:
		return STSectionSchedEventRing, nil
	}
	return 0, fmt.Errorf("event ring %d, want 0..2", ring)
}

// EventRingHead is the last sequence number written to the ring (state.dat
// 6.0: head is the last number written, 0 = never written; the next event
// the plugin writes gets head+1).
func (s *StateFile) EventRingHead(ring int) uint64 {
	id, err := EventRingSection(ring)
	if err != nil {
		return 0
	}
	return atomic.LoadUint64(s.u64(s.sections[id].Off))
}

// EventRingCount is the number of entries the ring holds.
func (s *StateFile) EventRingCount(ring int) uint64 {
	id, err := EventRingSection(ring)
	if err != nil {
		return 0
	}
	return uint64(s.sections[id].Count)
}

// EventReader follows one event ring the way 8.2 prescribes for
// clxone-dns-log: from head+1 at start, skipping overwritten entries.
// Sequence numbers start at 1 (0 = slot never written); Lost counts the
// entries this reader missed, per reader (hours per ring).
type EventReader struct {
	s    *StateFile
	id   uint32
	next uint64
	buf  []byte
	Lost uint64
}

// decodeEvent reads a copied event slot by offset.
func decodeEvent(b []byte) (ev STEvent) {
	le := binary.LittleEndian
	ev.Seq = le.Uint64(b[0:])
	ev.TimeMs = le.Uint64(b[8:])
	ev.Type = le.Uint16(b[16:])
	ev.Len = le.Uint16(b[18:])
	ev.Family = b[20]
	copy(ev.Client[:], b[24:40])
	ev.DomainID = le.Uint32(b[40:])
	ev.RuleID = le.Uint32(b[44:])
	copy(ev.Data[:], b[48:SizeSTEvent])
	return ev
}

// NewEventReader starts after the current head (events already written are
// not read; the first event it waits for is head+1). ring is RingSystem,
// RingSecurity or RingSchedule.
func (s *StateFile) NewEventReader(ring int) *EventReader {
	id, err := EventRingSection(ring)
	if err != nil {
		return &EventReader{s: s, id: STSectionEventRing, next: 1}
	}
	return &EventReader{s: s, id: id, next: atomic.LoadUint64(s.u64(s.sections[id].Off)) + 1}
}

// NewEventReaderFrom starts at a given sequence number (tests, resuming from
// a progress file).
func (s *StateFile) NewEventReaderFrom(ring int, seq uint64) *EventReader {
	id, err := EventRingSection(ring)
	if err != nil {
		id = STSectionEventRing
	}
	return &EventReader{s: s, id: id, next: seq}
}

// Next returns the next event, or ok=false when none is ready yet.
func (r *EventReader) Next() (ev STEvent, ok bool) {
	ring := r.s.sections[r.id]
	head := atomic.LoadUint64(r.s.u64(ring.Off))
	n := uint64(ring.Count)
	if r.next < 1 {
		r.next = 1 // 6.0: sequence numbers start at 1; 0 is never an event
	}
	for r.next <= head {
		// 6.0: sequence n lives in slot (n-1) % count.
		off := ring.Off + STRingHeaderSize + ((r.next-1)%n)*SizeSTEvent
		seq := r.s.u64(off)
		s1 := atomic.LoadUint64(seq)
		switch {
		case s1 == r.next:
			if r.buf == nil {
				r.buf = make([]byte, SizeSTEvent)
			}
			copy(r.buf, r.s.mem[off:off+SizeSTEvent])
			if atomic.LoadUint64(seq) != s1 {
				continue // overwritten while copying: s1 moved, loop again
			}
			ev = decodeEvent(r.buf)
			r.next++
			return ev, true
		case s1 < r.next || s1 == ^uint64(0):
			// Not written yet (0: the slot is still empty, or being written).
			return ev, false
		default:
			// Overwritten: jump to the oldest entry still in the ring.
			skipTo := uint64(1)
			if head >= n {
				skipTo = head - n + 1
			}
			if skipTo <= r.next {
				skipTo = r.next + 1
			}
			r.Lost += skipTo - r.next
			r.next = skipTo
		}
	}
	return ev, false
}
