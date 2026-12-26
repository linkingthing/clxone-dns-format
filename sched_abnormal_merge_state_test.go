//go:build unix

package format

import (
	"encoding/binary"
	"errors"
	"testing"
)

// state.dat 7.2 round trip: a writer (the plugin's layout) fills the three
// scheduling anomaly events in the scheduling ring; the EventReader decodes
// them and SchedMerged reads 280 (type 1), 284 (type 2) and 276 (type 7).
// A damaged file is refused and a short len reads 0.
func TestSchedMergedStateRoundTrip(t *testing.T) {
	img := state60Image(t, [3]uint64{0, 0, 3}, emptyCounters(), 1, nil, 0)
	s, err := newStateFile(img)
	if err != nil {
		t.Fatal(err)
	}
	if s.Header.FormatMajor != 7 || s.Header.FormatMinor != 2 {
		t.Fatalf("state header %d.%d, want 7.2", s.Header.FormatMajor, s.Header.FormatMinor)
	}
	ring := s.sections[STSectionSchedEventRing]
	put := func(seq uint64, typ uint16, ln uint16, merged uint32, off int) {
		b := make([]byte, SizeSTEvent)
		le := binary.LittleEndian
		le.PutUint64(b[0:], seq)
		le.PutUint64(b[8:], 1000+seq)
		le.PutUint16(b[16:], typ)
		le.PutUint16(b[18:], ln)
		b[20] = 4
		if off > 0 {
			le.PutUint32(b[48+off:], merged)
		}
		copy(s.mem[ring.Off+STRingHeaderSize+(seq-1)*SizeSTEvent:], b)
	}
	put(1, 1, EventLen(1), 11, EventSchedFailMergedOff)
	put(2, 2, EventLen(2), 22, EventSchedStaleMergedOff)
	put(3, 7, EventLen(7), 33, EventSchedFailRcodeMergedOff)

	r := s.NewEventReaderFrom(RingSchedule, 1)
	want := []struct {
		typ    uint16
		merged uint32
	}{{1, 11}, {2, 22}, {7, 33}}
	for i, w := range want {
		ev, ok := r.Next()
		if !ok {
			t.Fatalf("event %d not read", i+1)
		}
		if ev.Type != w.typ || ev.Len != EventLen(w.typ) || ev.SchedMerged() != w.merged {
			t.Errorf("event %d: type %d len %d merged %d, want type %d merged %d",
				i+1, ev.Type, ev.Len, ev.SchedMerged(), w.typ, w.merged)
		}
	}
	if _, ok := r.Next(); ok {
		t.Fatal("extra event")
	}

	// Short len (an event that stops before the merged bytes) reads 0.
	put(4, 1, 280, 44, EventSchedFailMergedOff)
	binary.LittleEndian.PutUint64(s.mem[ring.Off:], 4) // head = 4
	ev, ok := s.NewEventReaderFrom(RingSchedule, 4).Next()
	if !ok || ev.SchedMerged() != 0 {
		t.Fatalf("short len: ok %v merged %d, want 0", ok, ev.SchedMerged())
	}

	// A damaged state.dat is refused before any event is read.
	badHeader := append([]byte(nil), img...)
	badHeader[20] ^= 1 // header CRC covers bytes 0..251
	if _, err := Parse(badHeader, func(m uint16) bool { return m == StateFormatMajor }); !errors.Is(err, ErrHeaderCRC) {
		t.Fatalf("damaged header: %v, want ErrHeaderCRC", err)
	}
	if _, err := Parse(img[:len(img)-64], func(m uint16) bool { return m == StateFormatMajor }); !errors.Is(err, ErrFileSize) {
		t.Fatalf("truncated state.dat: %v, want ErrFileSize", err)
	}
	badMajor := append([]byte(nil), img...)
	binary.LittleEndian.PutUint16(badMajor[12:], 6) // 6.x is another major
	binary.LittleEndian.PutUint32(badMajor[252:], crc32c(badMajor[:252]))
	if _, err := newStateFile(badMajor); !errors.Is(err, ErrFormatMajor) {
		t.Fatalf("major 6: %v, want ErrFormatMajor", err)
	}
	// A ring whose count runs past its section is refused.
	badRing := append([]byte(nil), img...)
	f, err := Parse(img, func(m uint16) bool { return m == StateFormatMajor })
	if err != nil {
		t.Fatal(err)
	}
	tableOff := binary.LittleEndian.Uint32(img[44:])
	for i, sec := range f.Sections {
		if sec.ID == STSectionSchedEventRing {
			ent := tableOff + uint32(i)*SectionSize
			binary.LittleEndian.PutUint32(badRing[ent+28:], sec.Count+1)
		}
	}
	if _, err := newStateFile(badRing); err == nil {
		t.Fatal("ring with a count past its section accepted")
	}
}
