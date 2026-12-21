//go:build unix

package format

import (
	"path/filepath"
	"sync/atomic"
	"testing"
)

// P1-1: Pool/Member must not panic past the slot count and must return a
// seqlock-consistent copy (zero value when the counter stays odd).
func TestHealthWriterBoundsAndSeq(t *testing.T) {
	data, err := BuildHealthTable(
		[]*HTMemberSlot{{Flags: HTFlagInUse, DomainID: 1, TargetID: 10, RTTUs: 5}},
		[]*HTPoolSlot{{Flags: HTFlagInUse, DomainID: 2, PoolID: 3, Status: HTPoolUp}}, 7, 1, "test")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "health.tbl")
	if err := Publish(path, data, 0644); err != nil {
		t.Fatal(err)
	}
	w, err := OpenHealthWriter(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if got := w.Member(1); got != (HTMemberSlot{}) {
		t.Fatalf("member past count: %+v", got)
	}
	if got := w.Pool(1); got != (HTPoolSlot{}) {
		t.Fatalf("pool past count: %+v", got)
	}
	if _, ok := w.MemberSeq(1); ok {
		t.Fatal("MemberSeq past count ok")
	}
	if _, ok := w.PoolSeq(1); ok {
		t.Fatal("PoolSeq past count ok")
	}
	m, ok := w.MemberSeq(0)
	if !ok || m.DomainID != 1 || m.RTTUs != 5 {
		t.Fatalf("MemberSeq(0) = %+v %v", m, ok)
	}
	p, ok := w.PoolSeq(0)
	if !ok || p.PoolID != 3 || p.Status != HTPoolUp {
		t.Fatalf("PoolSeq(0) = %+v %v", p, ok)
	}
	// Counter odd: the writer is in the middle of an update, so no copy.
	atomic.StoreUint32(w.seq(w.memberOff), 1)
	if got, ok := w.MemberSeq(0); ok || got != (HTMemberSlot{}) {
		t.Fatalf("member with odd seq = %+v %v", got, ok)
	}
	if got := w.Member(0); got != (HTMemberSlot{}) {
		t.Fatalf("Member with odd seq = %+v", got)
	}
	atomic.StoreUint32(w.seq(w.memberOff), 0)
	atomic.StoreUint32(w.seq(w.poolOff), 1)
	if got, ok := w.PoolSeq(0); ok || got != (HTPoolSlot{}) {
		t.Fatalf("pool with odd seq = %+v %v", got, ok)
	}
	if got := w.Pool(0); got != (HTPoolSlot{}) {
		t.Fatalf("Pool with odd seq = %+v", got)
	}
}
