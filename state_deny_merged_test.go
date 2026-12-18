package format

import "testing"

// Type 3 events carry the number of denials they stand for at data[284]
// (04 section 8.3, 11-25); 0 (an older plugin) reads as 1.
func TestDenyMerged(t *testing.T) {
	var e STEvent
	e.Type = 3
	if got := e.DenyMerged(); got != 1 {
		t.Fatalf("0 read as %d, want 1", got)
	}
	e.Data[EventDenyMergedOff] = 7
	e.Data[EventDenyMergedOff+1] = 1
	if got := e.DenyMerged(); got != 263 {
		t.Fatalf("got %d, want 263", got)
	}
	if EventDenyMergedOff+4 > EventViewOff {
		t.Fatalf("merged count overlaps the names")
	}
}
