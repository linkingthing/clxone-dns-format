package format

import (
	"encoding/binary"
	"testing"
)

// TestSecCapacityEncoded: every CAPACITY field reaches its byte offset of
// sec.snap (05_sec.md 3.2; struct sec_capacity), including the three of 4.2
// at bytes 24, 28, 32 (the agent's event ring and scheduling-change table
// sizes; a 0 there makes the plugin use its defaults).
func TestSecCapacityEncoded(t *testing.T) {
	p := DefaultSecParams()
	p.Capacity = SecCapacity{
		OnlineSlots: 1001, DomainSlots: 1002, CacheBudgetMB: 1003, GlsbStatSlots: 1004, CmdRingSlots: 1005,
		EventRingSlots: 1006, SecEventRingSlots: 1007, SchedEventRingSlots: 1008, SchedTrackEntries: 1009,
	}
	data, err := BuildSecSnap(p, 1, "t", 0)
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(data, func(m uint16) bool { return m == SecFormatMajor })
	if err != nil {
		t.Fatal(err)
	}
	b, s, err := f.ReadSection(SecSectionCapacity)
	if err != nil || s.Size != SizeSecCapacity || len(b) != SizeSecCapacity {
		t.Fatalf("CAPACITY: %v %+v %d", err, s, len(b))
	}
	for off, want := range map[int]uint32{0: 1001, 4: 1002, 8: 1003, 12: 1004, 16: 1005, 20: 1006, 24: 1007, 28: 1008, 32: 1009} {
		if got := binary.LittleEndian.Uint32(b[off:]); got != want {
			t.Errorf("CAPACITY byte %d: %d, want %d", off, got, want)
		}
	}
	for i := 36; i < SizeSecCapacity; i++ {
		if b[i] != 0 {
			t.Errorf("CAPACITY reserved byte %d is %d", i, b[i])
		}
	}
}
