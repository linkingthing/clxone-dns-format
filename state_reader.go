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
	mem, err := syscall.Mmap(int(f.Fd()), 0, int(st.Size()), prot, syscall.MAP_SHARED)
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
		{STSectionStatus, 0, SizeSTStatus}, {STSectionCounters, 0, SizeSTCounters},
		{STSectionOnline, SizeSTOnline, 0}, {STSectionDomains, SizeSTDomain, 0}, {STSectionCache, SizeSTCache, 0},
		{STSectionGlsbStats, SizeSTGlsbStat, 0}, {STSectionCmdRing, SizeSTCmd, 0}, {STSectionEventRing, SizeSTEvent, 0},
		{STSectionTunnelClients, SizeSTTunClient, 0}, {STSectionTunnelZones, SizeSTTunZone, 0},
		{STSectionSecEventRing, SizeSTEvent, 0}, {STSectionSchedEventRing, SizeSTEvent, 0},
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
	if sec, ok := s.sections[STSectionRateStats]; ok && (sec.Stride != SizeSTRateStat || sec.Off%8 != 0 ||
		sec.Size < uint64(sec.Stride)*uint64(sec.Count)) {
		return nil, fmt.Errorf("section %d: stride %d count %d", STSectionRateStats, sec.Stride, sec.Count)
	}
	if sec, ok := s.sections[STSectionViewRec]; ok && (sec.Stride != SizeSTViewRec || sec.Off%8 != 0 ||
		sec.Count != STMaxViews || sec.Size < uint64(sec.Stride)*uint64(sec.Count)) {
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

// Slots returns the number of slots (or ring entries) of a section.
func (s *StateFile) Slots(id uint32) uint32 { return s.sections[id].Count }

func (s *StateFile) u32(off uint64) *uint32 { return (*uint32)(unsafe.Pointer(&s.mem[off])) }
func (s *StateFile) u64(off uint64) *uint64 { return (*uint64)(unsafe.Pointer(&s.mem[off])) }

// copySeq copies size bytes at off whose first word is a u32 seqlock.
func (s *StateFile) copySeq(off uint64, size int, out any) error {
	seq := s.u32(off)
	buf := make([]byte, size)
	for i := 0; i <= s.ReadRetry; i++ {
		s1 := atomic.LoadUint32(seq)
		if s1&1 != 0 {
			continue
		}
		copy(buf, s.mem[off:off+uint64(size)])
		if atomic.LoadUint32(seq) == s1 {
			return binary.Read(bytes.NewReader(buf), binary.LittleEndian, out)
		}
	}
	return ErrBusy
}

func (s *StateFile) entry(id uint32, i uint32, size int, out any) error {
	sec := s.sections[id]
	if i >= sec.Count {
		return fmt.Errorf("slot %d out of range (%d)", i, sec.Count)
	}
	return s.copySeq(sec.Off+uint64(i)*uint64(sec.Stride), size, out)
}

// Status copies STATUS.
func (s *StateFile) Status() (STStatus, error) {
	var v STStatus
	err := s.copySeq(s.sections[STSectionStatus].Off, SizeSTStatus, &v)
	return v, err
}

// Counters copies COUNTERS. They are plain atomic counters without a
// seqlock; each field is current, the set is not a snapshot.
func (s *StateFile) Counters() (STCounters, error) {
	var v STCounters
	off := s.sections[STSectionCounters].Off
	err := binary.Read(bytes.NewReader(s.mem[off:off+SizeSTCounters]), binary.LittleEndian, &v)
	return v, err
}

// HasViewRec tells whether the file has VIEW_REC (format 1.2).
func (s *StateFile) HasViewRec() bool {
	_, ok := s.sections[STSectionViewRec]
	return ok
}

// ViewRec reads the VIEW_REC row of COUNTERS view index i, each counter
// atomically (no seqlock, like COUNTERS). ok is false without the section.
func (s *StateFile) ViewRec(i uint32) (v STViewRec, ok bool) {
	sec, has := s.sections[STSectionViewRec]
	if !has || i >= sec.Count {
		return v, false
	}
	off := sec.Off + uint64(i)*SizeSTViewRec
	for k, p := range []*uint64{&v.Handled, &v.Rewritten, &v.DnssecSkipped, &v.OutsideWindow} {
		*p = atomic.LoadUint64(s.u64(off + uint64(k)*8))
	}
	return v, true
}

func (s *StateFile) Online(i uint32) (STOnline, error) {
	var v STOnline
	return v, s.entry(STSectionOnline, i, SizeSTOnline, &v)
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
	for i := uint32(0); i < s.Slots(STSectionOnline); i++ {
		o, err := s.Online(i)
		if err != nil {
			skipped++
			continue
		}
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

// EventRingHead is the ring's next sequence number (what the plugin writes
// next); 0 = never written.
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
// clxone-dns-log: from head at start, skipping overwritten entries. Lost
// counts the entries this reader missed, per reader (hours per ring).
type EventReader struct {
	s    *StateFile
	id   uint32
	next uint64
	Lost uint64
}

// NewEventReader starts at the current head of a ring (events before it are
// not read). ring is RingSystem, RingSecurity or RingSchedule.
func (s *StateFile) NewEventReader(ring int) *EventReader {
	id, err := EventRingSection(ring)
	if err != nil {
		return &EventReader{s: s, id: STSectionEventRing}
	}
	return &EventReader{s: s, id: id, next: atomic.LoadUint64(s.u64(s.sections[id].Off))}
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
	for r.next < head {
		off := ring.Off + STRingHeaderSize + (r.next%n)*SizeSTEvent
		seq := r.s.u64(off)
		s1 := atomic.LoadUint64(seq)
		switch {
		case s1 == r.next:
			buf := make([]byte, SizeSTEvent)
			copy(buf, r.s.mem[off:off+SizeSTEvent])
			if atomic.LoadUint64(seq) != s1 {
				continue // overwritten while copying: s1 moved, loop again
			}
			binary.Read(bytes.NewReader(buf), binary.LittleEndian, &ev)
			r.next++
			return ev, true
		case s1 < r.next || s1 == ^uint64(0):
			return ev, false // not written yet (or being written)
		default:
			// Overwritten: jump to the oldest entry still in the ring.
			skipTo := head - n
			if head < n {
				skipTo = 0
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
