//go:build unix

package format

import (
	"encoding/binary"
	"testing"
)

// stateWithViewRec builds a state.dat image like fakeState plus a VIEW_REC
// section (04_state_file.md 7.5) whose row i holds i*10+k in counter k.
func stateWithViewRec(t *testing.T, count uint32) (*StateFile, error) {
	t.Helper()
	status := make([]byte, SizeSTStatus)
	ring := func(stride, n uint32) []byte {
		b := make([]byte, STRingHeaderSize+int(stride*n))
		binary.LittleEndian.PutUint64(b, 1)
		return b
	}
	rows := make([]byte, SizeSTViewRec*int(count))
	for i := 0; i < int(count); i++ {
		for k := 0; k < 4; k++ {
			binary.LittleEndian.PutUint64(rows[i*SizeSTViewRec+k*8:], uint64(i*10+k))
		}
	}
	b := New(FileState, StateFormatMajor, StateFormatMinor, 1, "viewrec-test").
		AddScalar(STSectionStatus, status).
		AddSection(STSectionOnline, SectionRequired, SizeSTOnline, 4, make([]byte, SizeSTOnline*4)).
		AddSection(STSectionDomains, SectionRequired, SizeSTDomain, 4, make([]byte, SizeSTDomain*4)).
		AddSection(STSectionCache, SectionRequired, SizeSTCache, 4, make([]byte, SizeSTCache*4)).
		AddSection(STSectionGlsbStats, SectionRequired, SizeSTGlsbStat, 4, make([]byte, SizeSTGlsbStat*4)).
		AddScalar(STSectionCounters, make([]byte, SizeSTCounters)).
		AddSection(STSectionCmdRing, SectionRequired, SizeSTCmd, 4, ring(SizeSTCmd, 4)).
		AddSection(STSectionEventRing, SectionRequired, SizeSTEvent, 4, ring(SizeSTEvent, 4)).
		AddSection(STSectionTunnelClients, SectionRequired, SizeSTTunClient, 4, make([]byte, SizeSTTunClient*4)).
		AddSection(STSectionTunnelZones, SectionRequired, SizeSTTunZone, 4, make([]byte, SizeSTTunZone*4)).
		AddSection(STSectionSecEventRing, SectionRequired, SizeSTEvent, 4, ring(SizeSTEvent, 4)).
		AddSection(STSectionSchedEventRing, SectionRequired, SizeSTEvent, 4, ring(SizeSTEvent, 4)).
		AddSection(STSectionViewRec, 0, SizeSTViewRec, count, rows)
	img, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	return newStateFile(img)
}

func TestViewRec(t *testing.T) {
	s, err := stateWithViewRec(t, STMaxViews)
	if err != nil {
		t.Fatal(err)
	}
	if !s.HasViewRec() {
		t.Fatal("VIEW_REC not found")
	}
	v, ok := s.ViewRec(3)
	if !ok || v != (STViewRec{Handled: 30, Rewritten: 31, DnssecSkipped: 32, OutsideWindow: 33}) {
		t.Fatalf("row 3 = %+v %v", v, ok)
	}
	if _, ok := s.ViewRec(STMaxViews); ok {
		t.Fatal("row past the end read")
	}
	// a row count other than the 64 COUNTERS views is rejected
	if _, err := stateWithViewRec(t, 63); err == nil {
		t.Fatal("63 rows accepted")
	}
	// a file without the section (older than 1.2) still opens
	f := fakeState(t, 4, 1)
	if f.HasViewRec() {
		t.Fatal("VIEW_REC in a file without it")
	}
	if _, ok := f.ViewRec(0); ok {
		t.Fatal("row read from a file without VIEW_REC")
	}
}
