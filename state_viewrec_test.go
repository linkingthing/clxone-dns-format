//go:build unix

package format

import (
	"encoding/binary"
	"testing"
)

// stateWithViewRec builds a state.dat 6.0 image like fakeState plus a
// VIEW_REC section (04_state_file.md 7.5) with `shards` shards; row i of
// shard k holds i*10+k in counter k. COUNTERS has the same shard count.
func stateWithViewRec(t *testing.T, shards uint32) (*StateFile, error) {
	t.Helper()
	status := make([]byte, SizeSTStatus)
	ring := func(stride, n uint32) []byte {
		return make([]byte, STRingHeaderSize+int(stride*n))
	}
	counters := make([]byte, SizeSTCountersHeader+int(shards)*SizeSTCounterShard)
	rows := make([]byte, int(shards)*SizeSTViewRecShard)
	for k := uint32(0); k < shards; k++ {
		for i := 0; i < STMaxViews; i++ {
			for f := 0; f < 4; f++ {
				off := int(k)*SizeSTViewRecShard + i*SizeSTViewRec + f*8
				binary.LittleEndian.PutUint64(rows[off:], uint64(i*10+f+int(k)*1000))
			}
		}
	}
	b := New(FileState, StateFormatMajor, StateFormatMinor, 1, "viewrec-test").
		AddScalar(STSectionStatus, status).
		AddSection(STSectionOnline, SectionRequired, SizeSTOnline, 4, make([]byte, SizeSTOnline*4)).
		AddSection(STSectionGrayDay, SectionRequired, SizeSTGrayDay, 4, make([]byte, SizeSTGrayDay*4)).
		AddSection(STSectionDomains, SectionRequired, SizeSTDomain, 4, make([]byte, SizeSTDomain*4)).
		AddSection(STSectionCache, SectionRequired, SizeSTCache, 4, make([]byte, SizeSTCache*4)).
		AddSection(STSectionGlsbStats, SectionRequired, SizeSTGlsbStat, 4, make([]byte, SizeSTGlsbStat*4)).
		AddSection(STSectionCounters, SectionRequired, SizeSTCounterShard, shards, counters).
		AddSection(STSectionCmdRing, SectionRequired, SizeSTCmd, 4, ring(SizeSTCmd, 4)).
		AddSection(STSectionEventRing, SectionRequired, SizeSTEvent, 4, ring(SizeSTEvent, 4)).
		AddSection(STSectionTunnelClients, SectionRequired, SizeSTTunClient, 4, make([]byte, SizeSTTunClient*4)).
		AddSection(STSectionTunnelZones, SectionRequired, SizeSTTunZone, 4, make([]byte, SizeSTTunZone*4)).
		AddSection(STSectionSecEventRing, SectionRequired, SizeSTEvent, 4, ring(SizeSTEvent, 4)).
		AddSection(STSectionSchedEventRing, SectionRequired, SizeSTEvent, 4, ring(SizeSTEvent, 4)).
		AddSection(STSectionViewRec, 0, SizeSTViewRecShard, shards, rows)
	img, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	return newStateFile(img)
}

func TestViewRec(t *testing.T) {
	s, err := stateWithViewRec(t, 4)
	if err != nil {
		t.Fatal(err)
	}
	if !s.HasViewRec() {
		t.Fatal("VIEW_REC not found")
	}
	// sum over shards k=0..3 of (30+f+1000*k): 4*(30+f) + 6000
	v, ok := s.ViewRec(3)
	if !ok || v != (STViewRec{Handled: 6120, Rewritten: 6124, DnssecSkipped: 6128, OutsideWindow: 6132}) {
		t.Fatalf("row 3 = %+v %v", v, ok)
	}
	if _, ok := s.ViewRec(STMaxViews); ok {
		t.Fatal("row past the end read")
	}
	// a shard count that is not a power of two, or 0, or over the limit is rejected
	for _, n := range []uint32{0, 3, 63, 128} {
		if _, err := stateWithViewRec(t, n); err == nil {
			t.Fatalf("%d shards accepted", n)
		}
	}
	// a file without the section (optional) still opens
	f := fakeState(t, 4, 1)
	if f.HasViewRec() {
		t.Fatal("VIEW_REC in a file without it")
	}
	if _, ok := f.ViewRec(0); ok {
		t.Fatal("row read from a file without VIEW_REC")
	}
}
