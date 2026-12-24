package format

import (
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

// Names in events (04 8.3, state.dat 2.0): fixed fields, len per type, a
// name read only when len covers it.
func TestEventNames(t *testing.T) {
	want := map[uint16]uint16{1: 784, 2: 848, 3: 400, 4: 400, 5: 400, 6: 400, 7: 656, 8: 720, 9: 1104}
	for typ, n := range want {
		if got := EventLen(typ); got != n {
			t.Errorf("EventLen(%d) = %d, want %d", typ, got, n)
		}
	}
	var e STEvent
	e.Len = EventLen(2)
	copy(e.Data[EventViewOff:], "default")
	copy(e.Data[EventDomainOff:], "www.example.com")
	copy(e.Data[EventName3Off:], "192.0.2.1:80")
	if e.Name(EventViewOff) != "default" || e.Name(EventDomainOff) != "www.example.com" ||
		e.Name(EventName1Off) != "" || e.Name(EventName3Off) != "192.0.2.1:80" {
		t.Errorf("names %q %q %q %q", e.Name(EventViewOff), e.Name(EventDomainOff), e.Name(EventName1Off), e.Name(EventName3Off))
	}
	// a full field (no NUL): all 64 bytes, never past the field
	for i := 0; i < EventNameSize; i++ {
		e.Data[EventName1Off+i] = 'a'
	}
	if n := len(e.Name(EventName1Off)); n != EventNameSize {
		t.Errorf("full field: %d bytes", n)
	}
	// len short of the field (type 7 has no target): ""
	e.Len = EventLen(7)
	if e.Name(EventName3Off) != "" || e.Name(EventDomainOff) != "www.example.com" {
		t.Errorf("len 656: target %q domain %q", e.Name(EventName3Off), e.Name(EventDomainOff))
	}
	e.Len = EventName1Off + 1 // len inside a field: the field is not there
	if e.Name(EventName1Off) != "" {
		t.Errorf("len %d: name %q", e.Len, e.Name(EventName1Off))
	}
	if e.Name(-1) != "" || e.Name(len(e.Data)-10) != "" {
		t.Error("offset out of range")
	}
}

// The GLSB domain's field is 256 bytes (04 8.3, 2.0): a 253-byte name and a
// full 256-byte field come back whole, the field ends where the pool name
// starts, and a len that stops inside it hides it.
func TestEventDomainName(t *testing.T) {
	if EventNameFieldSize(EventDomainOff) != 256 || EventNameFieldSize(EventViewOff) != 64 ||
		EventNameFieldSize(EventName1Off) != 64 || EventDomainOff+EventDomainNameSize != EventName1Off {
		t.Fatal("field sizes")
	}
	long := strings.Repeat(strings.Repeat("a", 62)+".", 4) + "b" // 253 bytes
	var e STEvent
	e.Len = EventLen(1)
	copy(e.Data[EventDomainOff:], long)
	copy(e.Data[EventName1Off:], "pool")
	if got := e.Name(EventDomainOff); got != long {
		t.Errorf("253-byte domain: %d bytes", len(got))
	}
	for i := 0; i < EventDomainNameSize; i++ {
		e.Data[EventDomainOff+i] = 'x'
	}
	if got := e.Name(EventDomainOff); len(got) != EventDomainNameSize {
		t.Errorf("full domain field: %d bytes", len(got))
	}
	if e.Name(EventName1Off) != "pool" {
		t.Errorf("pool %q", e.Name(EventName1Off))
	}
	e.Len = EventDomainOff + EventDomainNameSize - 1
	if e.Name(EventDomainOff) != "" {
		t.Error("len inside the domain field")
	}
	e.Len = EventLen(7)
	if len(e.Name(EventDomainOff)) != EventDomainNameSize {
		t.Error("type 7 len covers the domain field")
	}
	// 255 bytes at most, cut on a UTF-8 boundary (format.TruncUTF8, plugin clxg_utf8_cut)
	zh := strings.Repeat("域", 90) // 270 bytes
	if got := TruncUTF8(zh, EventDomainNameMax); len(got) != 255 || got != strings.Repeat("域", 85) {
		t.Errorf("cut %d bytes", len(got))
	}
	if got := TruncUTF8("a"+zh, EventDomainNameMax); len(got) != 253 {
		t.Errorf("cut a+zh %d bytes", len(got))
	}
}

// state.dat 7.0 (12-24: GRAY_DAY section 15 added, st_online day fields
// moved out; 6.1, 12-22: GLSB_STATS pool-level rows; 6.0, 12-21: event ring
// seq from 1, COUNTERS and VIEW_REC per-core shards): the library reads
// major 7 only; a 6.x file is refused as another major version.
func TestStateMajor(t *testing.T) {
	img := fakeStateImage(t, 5, 1)
	if _, err := newStateFile(img); err != nil {
		t.Fatalf("6.1: %v", err)
	}
	h, err := parseHeader(img, FileState, func(uint16) bool { return true })
	if err != nil || h.FormatMajor != 7 || h.FormatMinor != StateFormatMinor || SizeSTEvent != 1152 {
		t.Fatalf("header %+v %v, event %d", h, err, SizeSTEvent)
	}
	if StateFormatMajor != 7 || StateFormatMinor != 0 {
		t.Fatalf("state version = %d.%d, want 7.0", StateFormatMajor, StateFormatMinor)
	}
	h.FormatMajor, h.FormatMinor = 6, 1
	hb, err := marshalHeader(h, binary.LittleEndian.Uint32(img[52:]))
	if err != nil {
		t.Fatal(err)
	}
	copy(img, hb)
	if _, err := newStateFile(img); !errors.Is(err, ErrFormatMajor) {
		t.Fatalf("6.1 file: %v, want ErrFormatMajor", err)
	}
}
