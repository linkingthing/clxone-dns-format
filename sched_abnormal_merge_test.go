package format

import (
	"encoding/binary"
	"testing"
	"unsafe"
)

// sec.snap 5.4 (57_sched_event_abnormal_merge.md): GLOBAL grows from 64 to
// 72 bytes with SchedAbnormalMergeS at 56, _pad2 at 58, SchedAbnormalRatePerS
// at 60, SchedChangeRatePerS at 64 and _reserved2 at 68.
func TestSecSchedAbnormalFields(t *testing.T) {
	if SecFormatMajor != 5 || SecFormatMinor != 4 {
		t.Fatalf("sec version %d.%d, want 5.4", SecFormatMajor, SecFormatMinor)
	}
	if SizeSecGlobal != 72 {
		t.Fatalf("SizeSecGlobal = %d, want 72", SizeSecGlobal)
	}
	var g SecGlobal
	if n := unsafe.Sizeof(g); n != 72 {
		t.Fatalf("sizeof(SecGlobal) = %d, want 72", n)
	}
	// The Go struct layout must match struct sec_global (05_sec.md 3.1).
	for _, c := range []struct {
		name string
		off  uintptr
		want uintptr
	}{
		{"WindowS", unsafe.Offsetof(g.WindowS), 4},
		{"OnlineIdleS", unsafe.Offsetof(g.OnlineIdleS), 8},
		{"DomainIdleS", unsafe.Offsetof(g.DomainIdleS), 12},
		{"EventLogMask", unsafe.Offsetof(g.EventLogMask), 16},
		{"NodataSOATTL", unsafe.Offsetof(g.NodataSOATTL), 20},
		{"NodataSOAMinimum", unsafe.Offsetof(g.NodataSOAMinimum), 24},
		{"WarmupUntilMs", unsafe.Offsetof(g.WarmupUntilMs), 32},
		{"ViolationKeepS", unsafe.Offsetof(g.ViolationKeepS), 40},
		{"SchedChangeIntervalS", unsafe.Offsetof(g.SchedChangeIntervalS), 44},
		{"PreferEcs", unsafe.Offsetof(g.PreferEcs), 48},
		{"TrustEcsOnly", unsafe.Offsetof(g.TrustEcsOnly), 49},
		{"NotSchedMergeS", unsafe.Offsetof(g.NotSchedMergeS), 50},
		{"NotSchedRatePerS", unsafe.Offsetof(g.NotSchedRatePerS), 52},
		{"SchedAbnormalMergeS", unsafe.Offsetof(g.SchedAbnormalMergeS), 56},
		{"_pad2", unsafe.Offsetof(g._pad2), 58},
		{"SchedAbnormalRatePerS", unsafe.Offsetof(g.SchedAbnormalRatePerS), 60},
		{"SchedChangeRatePerS", unsafe.Offsetof(g.SchedChangeRatePerS), 64},
		{"_reserved2", unsafe.Offsetof(g._reserved2), 68},
	} {
		if c.off != c.want {
			t.Errorf("%s at offset %d, want %d", c.name, c.off, c.want)
		}
	}

	g = SecGlobal{
		NotSchedMergeS: 0x1111, NotSchedRatePerS: 0x22222222,
		SchedAbnormalMergeS: 0x1234, SchedAbnormalRatePerS: 0x89abcdef,
		SchedChangeRatePerS: 0x01020304,
	}
	b := encodeSecGlobal(&g)
	if len(b) != 72 {
		t.Fatalf("encoded GLOBAL %d bytes, want 72", len(b))
	}
	le := binary.LittleEndian
	if le.Uint16(b[50:]) != 0x1111 || le.Uint32(b[52:]) != 0x22222222 {
		t.Errorf("5.3 fields at 50..55 = %x", b[50:56])
	}
	if le.Uint16(b[56:]) != 0x1234 {
		t.Errorf("bytes 56..57 = %x, want 3412", b[56:58])
	}
	if b[58] != 0 || b[59] != 0 {
		t.Errorf("_pad2 = %x, want 0", b[58:60])
	}
	if le.Uint32(b[60:]) != 0x89abcdef {
		t.Errorf("bytes 60..63 = %x, want efcdab89", b[60:64])
	}
	if le.Uint32(b[64:]) != 0x01020304 {
		t.Errorf("bytes 64..67 = %x, want 04030201", b[64:68])
	}
	for i := 68; i < 72; i++ {
		if b[i] != 0 {
			t.Errorf("_reserved2 byte %d = %d, want 0", i, b[i])
		}
	}

	p := DefaultSecParams()
	if p.Global.SchedAbnormalMergeS != 60 || p.Global.SchedAbnormalRatePerS != 200 ||
		p.Global.SchedChangeRatePerS != 500 {
		t.Errorf("defaults %d/%d/%d, want 60/200/500", p.Global.SchedAbnormalMergeS,
			p.Global.SchedAbnormalRatePerS, p.Global.SchedChangeRatePerS)
	}
	secs, err := EncodeSecParams(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckSecSectionSizes(secs); err != nil {
		t.Fatal(err)
	}
	data, err := BuildSecSnap(p, 1, "t", 0)
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(data, func(m uint16) bool { return m == SecFormatMajor })
	if err != nil {
		t.Fatal(err)
	}
	if f.Header.FormatMajor != 5 || f.Header.FormatMinor != 4 {
		t.Errorf("sec.snap header %d.%d, want 5.4", f.Header.FormatMajor, f.Header.FormatMinor)
	}
	gb, _, err := f.ReadSection(SecSectionGlobal)
	if err != nil || len(gb) != 72 {
		t.Fatalf("GLOBAL section: %d bytes, %v", len(gb), err)
	}
	if binary.LittleEndian.Uint16(gb[56:]) != 60 || binary.LittleEndian.Uint32(gb[60:]) != 200 ||
		binary.LittleEndian.Uint32(gb[64:]) != 500 {
		t.Errorf("GLOBAL 5.4 defaults in file: %x", gb[56:68])
	}
}

// state.dat 7.2 (57_sched_event_abnormal_merge.md): types 1, 2, 7 carry
// u32 merged at data[280], data[284] and data[276]; len unchanged.
func TestSchedMerged(t *testing.T) {
	if StateFormatMajor != 7 || StateFormatMinor != 2 {
		t.Fatalf("state version %d.%d, want 7.2", StateFormatMajor, StateFormatMinor)
	}
	for typ, want := range map[uint16]uint16{1: 784, 2: 848, 7: 656} {
		if got := EventLen(typ); got != want {
			t.Errorf("EventLen(%d) = %d, want %d", typ, got, want)
		}
	}
	if EventSchedFailMergedOff != 280 || EventSchedStaleMergedOff != 284 || EventSchedFailRcodeMergedOff != 276 {
		t.Fatalf("merged offsets %d %d %d, want 280 284 276",
			EventSchedFailMergedOff, EventSchedStaleMergedOff, EventSchedFailRcodeMergedOff)
	}
	// The 4 bytes sit after the type's own fields and before the names at 336.
	if EventSchedFailMergedOff < 276+4 || EventSchedStaleMergedOff < 280+4 ||
		EventSchedFailRcodeMergedOff < 274 || EventSchedStaleMergedOff+4 > EventViewOff {
		t.Fatal("merged overlaps a type's own fields or the names")
	}
	if EventSchedMergedOff(3) != 0 || EventSchedMergedOff(9) != 0 || EventSchedMergedOff(10) != 0 ||
		EventSchedMergedOff(0) != 0 {
		t.Error("non-anomaly type has a merged offset")
	}
	le := binary.LittleEndian
	for typ, off := range map[uint16]int{1: 280, 2: 284, 7: 276} {
		var e STEvent
		e.Type, e.Len = typ, EventLen(typ)
		if got := e.SchedMerged(); got != 0 {
			t.Errorf("type %d: 0 read as %d, want 0", typ, got)
		}
		le.PutUint32(e.Data[off:], 0x01020304)
		if got := e.SchedMerged(); got != 0x01020304 {
			t.Errorf("type %d: got %#x, want 0x01020304", typ, got)
		}
		// len covering only part of the 4 bytes: 0.
		for l := 0; l < off+4; l++ {
			e.Len = uint16(l)
			if got := e.SchedMerged(); got != 0 {
				t.Fatalf("type %d len %d: got %d, want 0", typ, l, got)
			}
		}
		e.Len = uint16(off + 4)
		if got := e.SchedMerged(); got != 0x01020304 {
			t.Errorf("type %d len %d: got %#x, want 0x01020304", typ, off+4, got)
		}
		// Another type with bytes at the same offset reads 0.
		for _, other := range []uint16{3, 4, 6, 8, 9, 10} {
			e.Type = other
			if got := e.SchedMerged(); got != 0 {
				t.Errorf("type %d read as %d, want 0", other, got)
			}
		}
	}
	// Type 10's merged (276) is unchanged: 0 reads as 1, 7 as 7.
	var n STEvent
	n.Type, n.Len = EventTypeNotSched, EventLen(EventTypeNotSched)
	if _, ok := n.NotSched(); !ok {
		t.Fatal("type 10 not decoded")
	}
	if v, _ := n.NotSched(); v.Merged != 1 {
		t.Errorf("type 10 merged 0 read as %d, want 1", v.Merged)
	}
	le.PutUint32(n.Data[EventNotSchedMergedOff:], 7)
	if v, _ := n.NotSched(); v.Merged != 7 {
		t.Errorf("type 10 merged 7 read as %d", v.Merged)
	}
	if n.SchedMerged() != 0 {
		t.Error("type 10 has a scheduling anomaly merged count")
	}
}
