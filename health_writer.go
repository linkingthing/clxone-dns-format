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
	return &HealthWriter{mem: mem, memberOff: ms.Off, poolOff: ps.Off, MemberSlots: ms.Count, PoolSlots: ps.Count,
		LayoutGen: binary.LittleEndian.Uint64(info)}, nil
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

// Pool reads pool slot i as stored.
func (w *HealthWriter) Pool(i uint32) HTPoolSlot {
	var s HTPoolSlot
	off := w.poolOff + uint64(i)*SizeHTPoolSlot
	binary.Read(bytes.NewReader(w.mem[off:off+SizeHTPoolSlot]), binary.LittleEndian, &s)
	return s
}

// Member reads member slot i as stored (for tests and the agent's own
// bookkeeping; the writer is the only one changing it, so no seqlock).
func (w *HealthWriter) Member(i uint32) HTMemberSlot {
	var s HTMemberSlot
	off := w.memberOff + uint64(i)*SizeHTMemberSlot
	binary.Read(bytes.NewReader(w.mem[off:off+SizeHTMemberSlot]), binary.LittleEndian, &s)
	return s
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
