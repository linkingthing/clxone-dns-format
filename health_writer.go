//go:build unix

package format

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"sync/atomic"
	"syscall"
	"unsafe"
)

// HealthWriter updates a published health table in place. Not safe for
// concurrent use: the agent has one writer goroutine (6.1).
type HealthWriter struct {
	mem         []byte
	memberOff   uint64
	poolOff     uint64
	MemberSlots uint32
	PoolSlots   uint32
	LayoutGen   uint64
	retryMax    uint32
}

// OpenHealthWriter maps path read-write after validating it.
func OpenHealthWriter(path string) (*HealthWriter, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	mem, err := syscall.Mmap(int(f.Fd()), 0, int(st.Size()), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("mmap %s: %w", path, err)
	}
	w, err := newHealthWriter(mem)
	if err != nil {
		syscall.Munmap(mem)
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return w, nil
}

func newHealthWriter(mem []byte) (*HealthWriter, error) {
	f, err := Parse(mem, func(m uint16) bool { return m == 1 })
	if err != nil {
		return nil, err
	}
	if f.Header.FileType != FileHealthTable {
		return nil, fmt.Errorf("file type %d, want health table", f.Header.FileType)
	}
	info, _, err := f.ReadSection(HTSectionInfo)
	if err != nil || len(info) < SizeHTInfo {
		return nil, fmt.Errorf("INFO missing")
	}
	_, ms, err := f.ReadSection(HTSectionMemberSlots)
	if err != nil {
		return nil, err
	}
	_, ps, err := f.ReadSection(HTSectionPoolSlots)
	if err != nil {
		return nil, err
	}
	if (ms.Count > 0 && ms.Stride != SizeHTMemberSlot) || (ps.Count > 0 && ps.Stride != SizeHTPoolSlot) {
		return nil, fmt.Errorf("bad slot stride")
	}
	retryMax := binary.LittleEndian.Uint32(info[16:])
	if retryMax > 64 {
		retryMax = 64
	}
	return &HealthWriter{mem: mem, memberOff: ms.Off, poolOff: ps.Off, MemberSlots: ms.Count, PoolSlots: ps.Count,
		LayoutGen: binary.LittleEndian.Uint64(info), retryMax: retryMax}, nil
}

// Close unmaps the file.
func (w *HealthWriter) Close() error { return syscall.Munmap(w.mem) }

// Sync asks the kernel to write dirty pages back (6.1: every 10 seconds).
func (w *HealthWriter) Sync() error { return msync(w.mem) }

func (w *HealthWriter) seq(off uint64) *uint32 {
	return (*uint32)(unsafe.Pointer(&w.mem[off]))
}

// write runs fill between the two increments of the slot's counter. Go
// atomics are sequentially consistent, so the plain stores in fill cannot
// move outside the pair (6.1).
func (w *HealthWriter) write(off uint64, size int, fill func(b []byte)) {
	seq := w.seq(off)
	atomic.AddUint32(seq, 1)
	fill(w.mem[off+4 : off+uint64(size)])
	atomic.AddUint32(seq, 1)
}

// SetMember replaces member slot i (everything but Seq).
func (w *HealthWriter) SetMember(i uint32, s *HTMemberSlot) error {
	if i >= w.MemberSlots {
		return fmt.Errorf("member slot %d out of range (%d)", i, w.MemberSlots)
	}
	var buf bytes.Buffer
	binary.Write(&buf, binary.LittleEndian, s)
	w.write(w.memberOff+uint64(i)*SizeHTMemberSlot, SizeHTMemberSlot, func(b []byte) { copy(b, buf.Bytes()[4:]) })
	return nil
}

// SetPool replaces pool slot i (everything but Seq).
func (w *HealthWriter) SetPool(i uint32, s *HTPoolSlot) error {
	if i >= w.PoolSlots {
		return fmt.Errorf("pool slot %d out of range (%d)", i, w.PoolSlots)
	}
	var buf bytes.Buffer
	binary.Write(&buf, binary.LittleEndian, s)
	w.write(w.poolOff+uint64(i)*SizeHTPoolSlot, SizeHTPoolSlot, func(b []byte) { copy(b, buf.Bytes()[4:]) })
	return nil
}

// snapshot copies the slot at off, which starts with its seqlock word, the
// way the plugin reads a slot (02_health_table.md 5.4): the copy is accepted
// only when the counter is even and unchanged. The writer is the only one
// changing slots (the agent's one health goroutine), so a retry loop is
// enough.
func (w *HealthWriter) snapshot(off uint64, buf []byte) bool {
	seq := w.seq(off)
	for i := uint32(0); i <= w.retryMax; i++ {
		s1 := atomic.LoadUint32(seq)
		if s1&1 != 0 {
			continue
		}
		copy(buf, w.mem[off:off+uint64(len(buf))])
		if atomic.LoadUint32(seq) == s1 {
			return true
		}
	}
	return false
}

// Pool reads pool slot i under its seqlock. A slot past the count, or one
// whose counter stays odd, reads as the zero value; PoolSeq tells the two
// apart from a real slot. The agent is the only writer (one goroutine, 6.1).
func (w *HealthWriter) Pool(i uint32) HTPoolSlot {
	s, _ := w.PoolSeq(i)
	return s
}

// PoolSeq is Pool with the accept flag of the seqlock read (false: out of
// range or still being written).
func (w *HealthWriter) PoolSeq(i uint32) (HTPoolSlot, bool) {
	var s HTPoolSlot
	if i >= w.PoolSlots {
		return s, false
	}
	off := w.poolOff + uint64(i)*SizeHTPoolSlot
	var buf [SizeHTPoolSlot]byte
	if !w.snapshot(off, buf[:]) {
		return s, false
	}
	binary.Read(bytes.NewReader(buf[:]), binary.LittleEndian, &s)
	return s, true
}

// Member reads member slot i under its seqlock (as Pool; the writer is the
// only one changing it).
func (w *HealthWriter) Member(i uint32) HTMemberSlot {
	s, _ := w.MemberSeq(i)
	return s
}

// MemberSeq is Member with the accept flag of the seqlock read (false: out
// of range or still being written).
func (w *HealthWriter) MemberSeq(i uint32) (HTMemberSlot, bool) {
	var s HTMemberSlot
	if i >= w.MemberSlots {
		return s, false
	}
	off := w.memberOff + uint64(i)*SizeHTMemberSlot
	var buf [SizeHTMemberSlot]byte
	if !w.snapshot(off, buf[:]) {
		return s, false
	}
	binary.Read(bytes.NewReader(buf[:]), binary.LittleEndian, &s)
	return s, true
}

// msync with MS_ASYNC (value 1 on Linux and Darwin).
func msync(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	_, _, e := syscall.Syscall(syscall.SYS_MSYNC, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 1)
	if e != 0 {
		return e
	}
	return nil
}
