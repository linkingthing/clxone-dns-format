package format

import (
	"encoding/binary"
	"strings"
	"testing"
)

// Not-scheduled event (52_not_glsb_reason_event.md, 12-25): glsb.snap 4.2
// section 26 DISABLED_NAME_INDEX, sec.snap 5.3 not_sched_* and
// event_log_mask bit 3, state.dat 7.1 event type 10.
func TestGlsbDisabledNameIndex(t *testing.T) {
	if GlsbFormatMajor != 4 || GlsbFormatMinor != 2 {
		t.Fatalf("glsb version %d.%d, want 4.2", GlsbFormatMajor, GlsbFormatMinor)
	}
	if SizeGlsbDisabledName != 32 {
		t.Fatalf("disabled name size %d, want 32", SizeGlsbDisabledName)
	}
	// No disabled domains: the optional section is absent.
	data, warn, err := BuildGlsb(namesSnapshot(), 42, "test", 0)
	if err != nil || len(warn) != 0 {
		t.Fatal(err, warn)
	}
	f, err := Parse(data, func(m uint16) bool { return m == GlsbFormatMajor })
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.ReadSection(GlsbSectionDisabledNameIndex); err == nil {
		t.Fatal("DISABLED_NAME_INDEX present without disabled domains")
	}

	s := namesSnapshot()
	s.Global.NameHashSeed = 77
	s.DisabledDomains = []GlsbDisabledDomain{
		{StableID: 101, RRType: 1, Name: "off.example.com", Aliases: []string{"off-alias.example.com"}},
		{StableID: 102, RRType: 28, Name: "off.example.com"}, // same name, another type
		{StableID: 103, RRType: 5, Name: "cname-off.example.com"},
	}
	data, warn, err = BuildGlsb(s, 43, "test", 0)
	if err != nil || len(warn) != 0 {
		t.Fatal(err, warn)
	}
	f, err = Parse(data, func(m uint16) bool { return m == GlsbFormatMajor })
	if err != nil {
		t.Fatal(err)
	}
	if f.Header.FormatMajor != 4 || f.Header.FormatMinor != 2 {
		t.Fatalf("header version %d.%d, want 4.2", f.Header.FormatMajor, f.Header.FormatMinor)
	}
	b, sec, err := f.ReadSection(GlsbSectionDisabledNameIndex)
	if err != nil {
		t.Fatal(err)
	}
	if sec.Stride != SizeGlsbDisabledName || sec.Count == 0 || sec.Count&(sec.Count-1) != 0 {
		t.Fatalf("section 26 stride %d count %d", sec.Stride, sec.Count)
	}
	if sec.Flags != 0 {
		t.Errorf("section 26 flags %#x, want optional (0)", sec.Flags)
	}
	blob, _, err := f.ReadSection(GlsbSectionBlob)
	if err != nil {
		t.Fatal(err)
	}
	type want struct {
		name  string
		alias uint8
		id    uint32
		rr    uint16
	}
	wants := []want{
		{"off.example.com", 0, 101, 1}, {"off-alias.example.com", 1, 101, 1},
		{"off.example.com", 0, 102, 28}, {"cname-off.example.com", 0, 103, 5},
	}
	got := map[want]bool{}
	for i := uint32(0); i < sec.Count; i++ {
		var r GlsbDisabledNameRec
		if err := binary.Read(strings.NewReader(string(b[i*uint32(sec.Stride):i*uint32(sec.Stride)+SizeGlsbDisabledName])), binary.LittleEndian, &r); err != nil {
			t.Fatal(err)
		}
		if r.NameLen == 0 {
			continue
		}
		wire := blob[r.NameOff : r.NameOff+uint32(r.NameLen)]
		name := n2t(wire)
		if h := fnv1a64(s.Global.NameHashSeed, wire); h != r.Hash {
			t.Errorf("%s: hash %#x, want %#x", name, r.Hash, h)
		}
		if r.StableID == 0 {
			t.Errorf("%s: stable id 0", name)
		}
		got[want{name, r.IsAlias, r.StableID, r.RRType}] = true
	}
	for _, w := range wants {
		if !got[w] {
			t.Errorf("missing disabled entry %+v (got %v)", w, got)
		}
	}

	// Bad disabled domains are left out with a warning.
	s = namesSnapshot()
	s.Global.NameHashSeed = 77
	s.DisabledDomains = []GlsbDisabledDomain{
		{StableID: 0, RRType: 1, Name: "noid.example.com"},
		{StableID: 201, RRType: 1, Name: "bad..name.example.com"},
		{StableID: 202, RRType: 1, Name: "a.example.com"}, // conflicts with the enabled domain of that name and type
		{StableID: 203, RRType: 1, Name: "dup.example.com"},
		{StableID: 204, RRType: 1, Name: "dup.example.com"},  // duplicate among disabled
		{StableID: 205, RRType: 28, Name: "dup.example.com"}, // same name, another type: kept
	}
	data, warn, err = BuildGlsb(s, 44, "test", 0)
	if err != nil {
		t.Fatal(err)
	}
	ws := strings.Join(warn, "\n")
	for _, sub := range []string{"stable id 0", "bad label length", "enabled domain", "disabled domain 203"} {
		if !strings.Contains(ws, sub) {
			t.Errorf("warnings miss %q:\n%s", sub, ws)
		}
	}
	f, err = Parse(data, func(m uint16) bool { return m == GlsbFormatMajor })
	if err != nil {
		t.Fatal(err)
	}
	b, sec, err = f.ReadSection(GlsbSectionDisabledNameIndex)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for i := uint32(0); i < sec.Count; i++ {
		if binary.LittleEndian.Uint16(b[i*uint32(sec.Stride)+12:]) != 0 {
			n++
		}
	}
	if n != 2 {
		t.Errorf("kept %d disabled entries, want 2 (dup AAAA and ...)", n)
	}
}

func TestSecNotSchedFields(t *testing.T) {
	if SecFormatMajor != 5 || SecFormatMinor != 4 {
		t.Fatalf("sec version %d.%d, want 5.4", SecFormatMajor, SecFormatMinor)
	}
	if EventLogNotSched != 1<<3 {
		t.Errorf("EventLogNotSched = %#x, want bit 3", EventLogNotSched)
	}
	g := SecGlobal{PreferEcs: 1, TrustEcsOnly: 1, NotSchedMergeS: 0x1234, NotSchedRatePerS: 0x89abcdef}
	b := encodeSecGlobal(&g)
	if len(b) != SizeSecGlobal || SizeSecGlobal != 72 {
		t.Fatalf("sec global size %d, want 72", len(b))
	}
	le := binary.LittleEndian
	if le.Uint16(b[50:]) != 0x1234 || le.Uint32(b[52:]) != 0x89abcdef {
		t.Errorf("bytes 50..55 = %x, want 3412efcdab89", b[50:56])
	}
	for _, i := range []int{58, 59, 68, 69, 70, 71} {
		if b[i] != 0 {
			t.Errorf("reserved byte %d = %d", i, b[i])
		}
	}
	if p := DefaultSecParams(); p.Global.NotSchedMergeS != 60 || p.Global.NotSchedRatePerS != 200 {
		t.Errorf("defaults %d/%d, want 60/200", p.Global.NotSchedMergeS, p.Global.NotSchedRatePerS)
	}
	data, err := BuildSecSnap(DefaultSecParams(), 1, "t", 0)
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(data, func(m uint16) bool { return m == SecFormatMajor })
	if err != nil {
		t.Fatal(err)
	}
	if f.Header.FormatMinor != 4 {
		t.Errorf("sec.snap minor %d, want 4", f.Header.FormatMinor)
	}
}

func TestNotSchedEventDecode(t *testing.T) {
	if StateFormatMajor != 7 || StateFormatMinor != 2 {
		t.Fatalf("state version %d.%d, want 7.2", StateFormatMajor, StateFormatMinor)
	}
	if EventLen(EventTypeNotSched) != 656 {
		t.Fatalf("EventLen(10) = %d, want 656", EventLen(EventTypeNotSched))
	}
	if EventNotSchedReasonOff != 272 || EventNotSchedFlagsOff != 273 || EventNotSchedMergedOff != 276 {
		t.Errorf("type 10 offsets %d %d %d", EventNotSchedReasonOff, EventNotSchedFlagsOff, EventNotSchedMergedOff)
	}
	for r, want := range map[uint8]string{1: "disabled", 2: "global off", 3: "security", 4: "window", 5: "local", 6: "mode", 7: "memory"} {
		if r == 0 || want == "" {
			t.Fatal("bad table")
		}
	}
	var ev STEvent
	ev.Type = EventTypeNotSched
	ev.Len = EventLen(EventTypeNotSched)
	qw, err := NameToWire("alias.example.com")
	if err != nil {
		t.Fatal(err)
	}
	copy(ev.Data[24:], qw)
	ev.Data[4] = byte(len(qw))
	ev.Data[EventNotSchedReasonOff] = NotSchedOutsideWindow
	ev.Data[EventNotSchedFlagsOff] = 0
	binary.LittleEndian.PutUint32(ev.Data[EventNotSchedMergedOff:], 7)
	copy(ev.Data[EventViewOff:], "view-a")
	copy(ev.Data[EventDomainOff:], "example.com")
	n, ok := ev.NotSched()
	if !ok {
		t.Fatal("NotSched not decoded")
	}
	if n.QName != "alias.example.com" || n.GlsbDomain != "example.com" || n.Reason != NotSchedOutsideWindow ||
		n.Flags != 0 || n.Merged != 7 || n.View != "view-a" {
		t.Errorf("decoded %+v", n)
	}
	// merged 0 reads as 1.
	ev.Data[EventNotSchedMergedOff] = 0
	if n, _ = ev.NotSched(); n.Merged != 1 {
		t.Errorf("merged 0 read as %d, want 1", n.Merged)
	}
	ev.Type = 9
	if _, ok := ev.NotSched(); ok {
		t.Error("type 9 decoded as type 10")
	}
}
