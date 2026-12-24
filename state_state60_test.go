//go:build unix

package format

import (
	"encoding/binary"
	"testing"
)

// buildState60 builds a state.dat image with the COUNTERS and optional
// VIEW_REC sections exactly as given (stride, count, payload).
func buildState60(t *testing.T, heads [3]uint64, cStride, cCount uint32, counters []byte,
	vrStride, vrCount uint32, viewrec []byte) []byte {
	t.Helper()
	status := make([]byte, SizeSTStatus)
	ring := func(stride, n uint32, head uint64) []byte {
		b := make([]byte, STRingHeaderSize+int(stride*n))
		binary.LittleEndian.PutUint64(b, head)
		return b
	}
	b := New(FileState, StateFormatMajor, StateFormatMinor, 1, "state60-test").
		AddScalar(STSectionStatus, status).
		AddSection(STSectionOnline, SectionRequired, SizeSTOnline, 4, make([]byte, SizeSTOnline*4)).
		AddSection(STSectionGrayDay, SectionRequired, SizeSTGrayDay, 4, make([]byte, SizeSTGrayDay*4)).
		AddSection(STSectionDomains, SectionRequired, SizeSTDomain, 4, make([]byte, SizeSTDomain*4)).
		AddSection(STSectionCache, SectionRequired, SizeSTCache, 4, make([]byte, SizeSTCache*4)).
		AddSection(STSectionGlsbStats, SectionRequired, SizeSTGlsbStat, 4, make([]byte, SizeSTGlsbStat*4)).
		AddSection(STSectionCounters, SectionRequired, cStride, cCount, counters).
		AddSection(STSectionCmdRing, SectionRequired, SizeSTCmd, 4, ring(SizeSTCmd, 4, 0)).
		AddSection(STSectionEventRing, SectionRequired, SizeSTEvent, 4, ring(SizeSTEvent, 4, heads[0])).
		AddSection(STSectionTunnelClients, SectionRequired, SizeSTTunClient, 4, make([]byte, SizeSTTunClient*4)).
		AddSection(STSectionTunnelZones, SectionRequired, SizeSTTunZone, 4, make([]byte, SizeSTTunZone*4)).
		AddSection(STSectionSecEventRing, SectionRequired, SizeSTEvent, 4, ring(SizeSTEvent, 4, heads[1])).
		AddSection(STSectionSchedEventRing, SectionRequired, SizeSTEvent, 4, ring(SizeSTEvent, 4, heads[2]))
	if viewrec != nil || vrCount != 0 {
		b = b.AddSection(STSectionViewRec, 0, vrStride, vrCount, viewrec)
	}
	img, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	return img
}

func state60Image(t *testing.T, heads [3]uint64, counters []byte, counterShards uint32, viewrec []byte, viewrecShards uint32) []byte {
	t.Helper()
	return buildState60(t, heads, SizeSTCounterShard, counterShards, counters,
		SizeSTViewRecShard, viewrecShards, viewrec)
}

// emptyCounters returns a one-shard empty COUNTERS section.
func emptyCounters() []byte {
	return make([]byte, SizeSTCounters)
}

// A writer takes head (fetch_add) and writes the slot afterwards: between
// the two a slot is still all zero. The reader must wait for it, never
// accept the zero slot as event 0 (12-21 audit P0-1; state.dat 6.0: sequence
// numbers start at 1, slots are (seq-1) % count, head is the last sequence
// written).
func TestEventReaderZeroSlotIsNotAnEvent(t *testing.T) {
	img := state60Image(t, [3]uint64{1, 1, 1}, emptyCounters(), 1, nil, 0)
	s, err := newStateFile(img)
	if err != nil {
		t.Fatal(err)
	}
	// All three rings: system, security, scheduling.
	for _, ringID := range []int{RingSystem, RingSecurity, RingSchedule} {
		if got := s.EventRingHead(ringID); got != 1 {
			t.Fatalf("ring %d head %d, want 1", ringID, got)
		}
		for _, r := range []*EventReader{s.NewEventReaderFrom(ringID, 1), s.NewEventReaderFrom(ringID, 0)} {
			if ev, ok := r.Next(); ok {
				t.Fatalf("ring %d all-zero slot read as event %+v", ringID, ev)
			}
			if r.Lost != 0 {
				t.Fatalf("ring %d lost %d before any event", ringID, r.Lost)
			}
		}
		if ev, ok := s.NewEventReader(ringID).Next(); ok {
			t.Fatalf("ring %d reader from head read %+v", ringID, ev)
		}
	}
	// Write event 1 into slot 0: the reader started at 0 (treated as 1) gets it.
	ring := s.sections[STSectionEventRing]
	ev := make([]byte, SizeSTEvent)
	binary.LittleEndian.PutUint64(ev[0:], 1)
	binary.LittleEndian.PutUint64(ev[8:], 7777)
	binary.LittleEndian.PutUint16(ev[16:], 3)
	copy(s.mem[ring.Off+STRingHeaderSize:], ev)
	got, ok := s.NewEventReaderFrom(RingSystem, 0).Next()
	if !ok || got.Seq != 1 || got.TimeMs != 7777 || got.Type != 3 {
		t.Fatalf("event 1: %+v ok %v", got, ok)
	}
	// A fresh file: head 0, the first event has sequence 1 and sits in slot 0.
	fresh, err := newStateFile(state60Image(t, [3]uint64{0, 0, 0}, emptyCounters(), 1, nil, 0))
	if err != nil {
		t.Fatal(err)
	}
	if fresh.EventRingHead(RingSystem) != 0 {
		t.Fatalf("fresh head %d", fresh.EventRingHead(RingSystem))
	}
	if _, ok := fresh.NewEventReader(RingSystem).Next(); ok {
		t.Fatal("event read from a fresh ring")
	}
}

// Slots are (seq-1) % count, so slot 0 holds the first event; an overwritten
// reader jumps to head-count+1 and counts the missed sequence numbers.
func TestEventReaderSeqFromOneAndWrap(t *testing.T) {
	img := state60Image(t, [3]uint64{10, 0, 0}, emptyCounters(), 1, nil, 0)
	s, err := newStateFile(img)
	if err != nil {
		t.Fatal(err)
	}
	ring := s.sections[STSectionEventRing]
	// slots 1..4; head 10: sequences 7..10 are still in the ring at slots
	// (seq-1)%4: 7 -> 2, 8 -> 3, 9 -> 0, 10 -> 1.
	for seq := uint64(7); seq <= 10; seq++ {
		off := ring.Off + STRingHeaderSize + ((seq-1)%4)*SizeSTEvent
		ev := make([]byte, SizeSTEvent)
		binary.LittleEndian.PutUint64(ev[0:], seq)
		binary.LittleEndian.PutUint64(ev[8:], 5000+seq)
		binary.LittleEndian.PutUint16(ev[16:], 3)
		copy(s.mem[off:], ev)
	}
	r := s.NewEventReaderFrom(RingSystem, 1)
	var seqs []uint64
	for {
		ev, ok := r.Next()
		if !ok {
			break
		}
		seqs = append(seqs, ev.Seq)
	}
	if len(seqs) != 4 || seqs[0] != 7 || seqs[3] != 10 {
		t.Fatalf("read %v, want 7..10", seqs)
	}
	if r.Lost != 6 {
		t.Fatalf("Lost %d, want 6", r.Lost)
	}
}

// COUNTERS is a shared header (view names, view_count, internal) followed by
// count per-core shards; Counters() sums the shard counters. VIEW_REC is
// STMaxViews rows in each of its shards; ViewRec(i) sums row i.
func TestCountersSharded(t *testing.T) {
	const shards = 4
	hdr := make([]byte, SizeSTCountersHeader)
	binary.LittleEndian.PutUint32(hdr[0:], 2)      // view_count
	binary.LittleEndian.PutUint64(hdr[8+3*8:], 42) // internal[3]
	copy(hdr[8+32*8:], "view-a")
	copy(hdr[8+32*8+64:], "view-b")
	sh := make([]byte, shards*SizeSTCounterShard)
	for k := 0; k < shards; k++ {
		o := k * SizeSTCounterShard
		le := binary.LittleEndian
		le.PutUint64(sh[o+0:], uint64(10*(k+1)))     // total_queries
		le.PutUint64(sh[o+8:], uint64(k+1))          // denied
		le.PutUint64(sh[o+16:], uint64(2*(k+1)))     // err_responses
		le.PutUint64(sh[o+24:], uint64(3*(k+1)))     // new_v4
		le.PutUint64(sh[o+32:], uint64(4*(k+1)))     // new_v6
		le.PutUint64(sh[o+40+7*8:], uint64(5*(k+1))) // by_qtype[7]
		vo := o + 5*8 + 256*8
		le.PutUint64(sh[vo+0:], uint64(100*(k+1))) // view 0 queries
		le.PutUint64(sh[vo+8:], uint64(10*(k+1)))  // view 0 denied
		le.PutUint64(sh[vo+16:], uint64(k+1))      // view 0 err
		le.PutUint64(sh[vo+3*8:], uint64(7*(k+1))) // view 1 queries
	}
	counters := append(hdr, sh...)
	const vrShards = shards
	vr := make([]byte, vrShards*SizeSTViewRecShard)
	for k := 0; k < vrShards; k++ {
		for f := 0; f < 4; f++ {
			binary.LittleEndian.PutUint64(vr[k*SizeSTViewRecShard+3*SizeSTViewRec+f*8:], uint64(30+f+k))
		}
	}
	img := state60Image(t, [3]uint64{0, 0, 0}, counters, shards, vr, vrShards)
	s, err := newStateFile(img)
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.Counters()
	if err != nil {
		t.Fatal(err)
	}
	if c.ViewCount != 2 || c.Internal[3] != 42 ||
		string(c.Views[0].Name[:6]) != "view-a" || string(c.Views[1].Name[:6]) != "view-b" {
		t.Fatalf("header: %+v", c)
	}
	if c.TotalQueries != 100 || c.Denied != 10 || c.ErrResponses != 20 || c.NewV4 != 30 || c.NewV6 != 40 || c.ByQtype[7] != 50 {
		t.Fatalf("sums: %+v", c)
	}
	if c.Views[0].Queries != 1000 || c.Views[0].Denied != 100 || c.Views[0].ErrResponses != 10 || c.Views[1].Queries != 70 {
		t.Fatalf("view sums: %+v %+v", c.Views[0], c.Views[1])
	}
	v, ok := s.ViewRec(3)
	// sum over k=0..3 of (30+f+k) = 4*(30+f) + 6
	want := STViewRec{Handled: 126, Rewritten: 130, DnssecSkipped: 134, OutsideWindow: 138}
	if !ok || v != want {
		t.Fatalf("ViewRec(3) = %+v %v, want %+v", v, ok, want)
	}
	if _, ok := s.ViewRec(STMaxViews); ok {
		t.Fatal("row past the end read")
	}
}

// Layout validation: stride, count (power of two, 1..STMaxShards), section
// size, and VIEW_REC shard count must match COUNTERS.
func TestState60RejectsBadShardSections(t *testing.T) {
	good := emptyCounters()
	cases := []struct {
		name              string
		cStride, cCount   uint32
		counters          []byte
		vrStride, vrCount uint32
		viewrec           []byte
	}{
		{"counters stride 0", 0, 1, good, SizeSTViewRecShard, 0, nil},
		{"counters 0 shards", SizeSTCounterShard, 0, good, SizeSTViewRecShard, 0, nil},
		{"counters 3 shards", SizeSTCounterShard, 3, make([]byte, 3*SizeSTCounterShard), SizeSTViewRecShard, 0, nil},
		{"counters 128 shards", SizeSTCounterShard, 128, make([]byte, 128*SizeSTCounterShard), SizeSTViewRecShard, 0, nil},
		{"counters short", SizeSTCounterShard, 2, make([]byte, SizeSTCountersHeader+SizeSTCounterShard), SizeSTViewRecShard, 0, nil},
		{"viewrec shard count differs", SizeSTCounterShard, 1, good, SizeSTViewRecShard, 2, make([]byte, 2*SizeSTViewRecShard)},
		{"viewrec stride bad", SizeSTCounterShard, 1, good, SizeSTViewRec, 1, make([]byte, SizeSTViewRecShard)},
	}
	for _, c := range cases {
		img := buildState60(t, [3]uint64{0, 0, 0}, c.cStride, c.cCount, c.counters, c.vrStride, c.vrCount, c.viewrec)
		if _, err := newStateFile(img); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
}
