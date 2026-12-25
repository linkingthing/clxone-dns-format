//go:build unix

package format

import (
	"encoding/binary"
	"testing"
)

// A GLSB_STATS pool-level row (state.dat 6.1: pool_id != 0, target_kind 0,
// target_id 0) has the same 88-byte layout as the domain and member rows;
// the agent's reader returns it with its pool id and the four pool counts.
func TestGlsbStatPoolRow(t *testing.T) {
	row := func(seq, flags, domain, pool uint32, kind uint8, target uint32, selected, degraded, cache, fallback uint64) []byte {
		b := make([]byte, SizeSTGlsbStat)
		le := binary.LittleEndian
		le.PutUint32(b[0:], seq)
		le.PutUint32(b[4:], flags)
		le.PutUint32(b[8:], domain)
		le.PutUint32(b[12:], pool)
		b[16] = kind
		le.PutUint32(b[20:], target)
		le.PutUint64(b[24:], selected)
		le.PutUint64(b[32:], degraded)
		le.PutUint64(b[40:], cache)
		le.PutUint64(b[56:], fallback)
		return b
	}
	domain := row(2, STFlagInUse, 7, 0, 0, 0, 10, 1, 2, 3)
	pool := row(2, STFlagInUse, 7, 9, 0, 0, 8, 2, 4, 1)
	member := row(2, STFlagInUse, 7, 9, 1, 11, 6, 1, 0, 0)
	payload := append(append(append([]byte{}, domain...), pool...), member...)
	status := make([]byte, SizeSTStatus)
	ring := func(stride, n uint32) []byte {
		return make([]byte, STRingHeaderSize+int(stride*n))
	}
	b := New(FileState, StateFormatMajor, StateFormatMinor, 1, "poolstat-test").
		AddScalar(STSectionStatus, status).
		AddSection(STSectionOnline, SectionRequired, SizeSTOnline, 4, make([]byte, SizeSTOnline*4)).
		AddSection(STSectionGrayDay, SectionRequired, SizeSTGrayDay, 4, make([]byte, SizeSTGrayDay*4)).
		AddSection(STSectionDomains, SectionRequired, SizeSTDomain, 4, make([]byte, SizeSTDomain*4)).
		AddSection(STSectionCache, SectionRequired, SizeSTCache, 4, make([]byte, SizeSTCache*4)).
		AddSection(STSectionGlsbStats, SectionRequired, SizeSTGlsbStat, 3, payload).
		AddSection(STSectionCounters, SectionRequired, SizeSTCounterShard, 1, make([]byte, SizeSTCounters)).
		AddSection(STSectionCmdRing, SectionRequired, SizeSTCmd, 4, ring(SizeSTCmd, 4)).
		AddSection(STSectionEventRing, SectionRequired, SizeSTEvent, 4, ring(SizeSTEvent, 4)).
		AddSection(STSectionTunnelClients, SectionRequired, SizeSTTunClient, 4, make([]byte, SizeSTTunClient*4)).
		AddSection(STSectionTunnelZones, SectionRequired, SizeSTTunZone, 4, make([]byte, SizeSTTunZone*4)).
		AddSection(STSectionSecEventRing, SectionRequired, SizeSTEvent, 4, ring(SizeSTEvent, 4)).
		AddSection(STSectionSchedEventRing, SectionRequired, SizeSTEvent, 4, ring(SizeSTEvent, 4))
	img, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	if SizeSTGlsbStat != 88 {
		t.Fatalf("SizeSTGlsbStat = %d, want 88", SizeSTGlsbStat)
	}
	s, err := newStateFile(img)
	if err != nil {
		t.Fatal(err)
	}
	if s.Header.FormatMajor != 7 || s.Header.FormatMinor != 1 {
		t.Fatalf("version %d.%d, want 7.1", s.Header.FormatMajor, s.Header.FormatMinor)
	}
	var got []STGlsbStat
	if skipped := s.EachGlsbStat(func(_ uint32, g *STGlsbStat) { got = append(got, *g) }); skipped != 0 || len(got) != 3 {
		t.Fatalf("rows %d skipped %d", len(got), skipped)
	}
	if got[0].PoolID != 0 || got[0].TargetID != 0 || got[0].Selected != 10 || got[0].SelectedDegraded != 1 ||
		got[0].CacheHits != 2 || got[0].FallbackUsed != 3 {
		t.Errorf("domain row %+v", got[0])
	}
	if got[1].DomainID != 7 || got[1].PoolID != 9 || got[1].TargetKind != 0 || got[1].TargetID != 0 ||
		got[1].Selected != 8 || got[1].SelectedDegraded != 2 || got[1].CacheHits != 4 || got[1].FallbackUsed != 1 {
		t.Errorf("pool row %+v", got[1])
	}
	if got[2].PoolID != 9 || got[2].TargetKind != 1 || got[2].TargetID != 11 || got[2].Selected != 6 ||
		got[2].SelectedDegraded != 1 || got[2].CacheHits != 0 || got[2].FallbackUsed != 0 {
		t.Errorf("member row %+v", got[2])
	}
}
