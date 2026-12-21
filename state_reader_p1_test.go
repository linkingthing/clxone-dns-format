//go:build unix

package format

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func putLittle(t *testing.T, dst []byte, v any) {
	t.Helper()
	var b bytes.Buffer
	if err := binary.Write(&b, binary.LittleEndian, v); err != nil {
		t.Fatal(err)
	}
	copy(dst, b.Bytes())
}

func sampleOnline() STOnline {
	return STOnline{
		Flags: STFlagInUse | OnlineSubnet, Addr: [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		Family: 6, PrefixLen: 64, BanMode: 2, BanReason: 7, QosLimit: 55,
		BanUntilMs: 1001, FirstSeenMs: 1002, LastSeenMs: 1003, Parent: 11, Children: 12,
		Region: [4]uint32{1, 2, 3, 4}, ISP: 5, ASN: 6, CurConcurrency: -7,
		TotalQueries: 8, AuthAnswers: 9, ErrResponses: 10, DeniedQueries: 11,
		DenyReasons: 12, Violations: 13, WindowStartMs: 14, WinRequests: 15, WinUntrust: 16,
		WinAbnormalType: 17, WinRD0: 18, WinServfail: 19, WinLowTTL: 20, Day: 20261221, DayQueries: 21,
	}
}

// P1-3: hand decode of ONLINE matches the struct layout.
func TestOnlineDecode(t *testing.T) {
	s, err := newStateFile(state60Image(t, [3]uint64{0, 0, 0}, emptyCounters(), 1, nil, 0))
	if err != nil {
		t.Fatal(err)
	}
	want := sampleOnline()
	sec := s.sections[STSectionOnline]
	putLittle(t, s.mem[sec.Off:sec.Off+SizeSTOnline], &want)
	got, err := s.Online(0)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("Online = %+v, want %+v", got, want)
	}
	if _, err := s.Online(s.Slots(STSectionOnline)); err == nil {
		t.Fatal("out-of-range Online accepted")
	}
	// EachOnline skips nothing and reports the same entry.
	n := 0
	if skipped := s.EachOnline(func(slot uint32, o *STOnline) {
		n++
		if *o != want {
			t.Fatalf("EachOnline got %+v", *o)
		}
	}); skipped != 0 || n != 1 {
		t.Fatalf("EachOnline n=%d skipped=%d", n, skipped)
	}
}

// P1-3: polling ONLINE allocates no scratch buffer per slot.
func TestEachOnlineAllocs(t *testing.T) {
	s, err := newStateFile(state60Image(t, [3]uint64{0, 0, 0}, emptyCounters(), 1, nil, 0))
	if err != nil {
		t.Fatal(err)
	}
	sec := s.sections[STSectionOnline]
	for i := uint32(0); i < sec.Count; i++ {
		o := sampleOnline()
		putLittle(t, s.mem[sec.Off+uint64(i)*uint64(sec.Stride):], &o)
	}
	fn := func(slot uint32, o *STOnline) {}
	var n int
	// The entry handed to fn may escape once per call, never per slot.
	if a := testing.AllocsPerRun(20, func() { n = s.EachOnline(fn) }); a > 1 {
		t.Fatalf("EachOnline allocs = %v, want <= 1", a)
	}
	if n != 0 {
		t.Fatalf("skipped %d", n)
	}
}

func sampleEvent(seq uint64) STEvent {
	ev := STEvent{
		Seq: seq, TimeMs: 9000 + seq, Type: 9, Len: 1104, Family: 4,
		Client: [16]byte{9, 8, 7, 6, 5, 4, 3, 2, 1}, DomainID: 31, RuleID: 32,
	}
	for i := range ev.Data {
		ev.Data[i] = byte(i*7 + 3)
	}
	return ev
}

// P1-4: hand decode of an event matches the struct layout.
func TestEventDecode(t *testing.T) {
	s, err := newStateFile(state60Image(t, [3]uint64{1, 0, 0}, emptyCounters(), 1, nil, 0))
	if err != nil {
		t.Fatal(err)
	}
	want := sampleEvent(1)
	ring := s.sections[STSectionEventRing]
	putLittle(t, s.mem[ring.Off+STRingHeaderSize:ring.Off+STRingHeaderSize+SizeSTEvent], &want)
	got, ok := s.NewEventReaderFrom(RingSystem, 1).Next()
	if !ok || got != want {
		t.Fatalf("Next = %+v ok %v, want %+v", got, ok, want)
	}
}

// P1-4: the event reader reuses its buffer across events.
func TestEventNextAllocs(t *testing.T) {
	img := state60Image(t, [3]uint64{4, 0, 0}, emptyCounters(), 1, nil, 0)
	s, err := newStateFile(img)
	if err != nil {
		t.Fatal(err)
	}
	ring := s.sections[STSectionEventRing]
	for seq := uint64(1); seq <= 4; seq++ {
		ev := sampleEvent(seq)
		off := ring.Off + STRingHeaderSize + ((seq-1)%4)*SizeSTEvent
		putLittle(t, s.mem[off:off+SizeSTEvent], &ev)
	}
	r := s.NewEventReaderFrom(RingSystem, 1)
	drain := func() {
		r.next = 1
		for {
			if ev, ok := r.Next(); !ok {
				break
			} else if ev.Seq < 1 || ev.Seq > 4 {
				t.Fatalf("bad event %+v", ev)
			}
		}
	}
	if a := testing.AllocsPerRun(20, drain); a > 0 {
		t.Fatalf("EventReader.Next allocs = %v, want 0", a)
	}
}
