//go:build unix

package format

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestHealthWriterRoundTrip(t *testing.T) {
	members := []*HTMemberSlot{
		{Flags: HTFlagInUse, DomainID: 1, TargetID: 10, TargetKind: 1, Reach: HTReachUp, RTTUs: 5, Seq: 99},
		nil,
		{Flags: HTFlagInUse, DomainID: 2, PoolID: 3, TargetID: 11, TargetKind: 2},
	}
	pools := []*HTPoolSlot{{Flags: HTFlagInUse, DomainID: 2, PoolID: 3, Status: HTPoolLocked}}
	data, err := BuildHealthTable(members, pools, 7, 1, "test")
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
	if w.MemberSlots != 3 || w.PoolSlots != 1 || w.LayoutGen != 7 {
		t.Fatalf("writer %+v", w)
	}
	// Build writes Seq 0 whatever the input says.
	if got := w.Member(0); got.Seq != 0 || got.RTTUs != 5 || got.DomainID != 1 {
		t.Fatalf("slot 0 %+v", got)
	}
	if got := w.Member(1); got != (HTMemberSlot{}) {
		t.Fatalf("free slot %+v", got)
	}

	s := w.Member(2)
	s.Reach, s.ValidUntilMs, s.HealthVersion, s.Seq = HTReachDown, 12345, 8, 777
	if err := w.SetMember(2, &s); err != nil {
		t.Fatal(err)
	}
	got := w.Member(2)
	// One write = two increments: the counter is even again and moved by 2;
	// the Seq in the argument is ignored.
	if got.Seq != 2 || got.Reach != HTReachDown || got.ValidUntilMs != 12345 || got.HealthVersion != 8 ||
		got.DomainID != 2 || got.PoolID != 3 {
		t.Fatalf("after write %+v", got)
	}
	if err := w.SetMember(2, &s); err != nil || w.Member(2).Seq != 4 {
		t.Fatalf("second write seq %d err %v", w.Member(2).Seq, err)
	}
	if err := w.SetMember(3, &s); err == nil {
		t.Fatal("out-of-range member slot accepted")
	}
	if err := w.SetPool(0, &HTPoolSlot{Flags: HTFlagInUse, DomainID: 2, PoolID: 3, Status: HTPoolUp, Version: 5}); err != nil {
		t.Fatal(err)
	}
	if err := w.SetPool(1, &HTPoolSlot{}); err == nil {
		t.Fatal("out-of-range pool slot accepted")
	}
	if err := w.Sync(); err != nil {
		t.Fatal(err)
	}

	// Changes are in the file, not only in this mapping; the header CRCs
	// still validate (writable files carry no body CRC).
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(raw, func(m uint16) bool { return m == 1 })
	if err != nil {
		t.Fatalf("file no longer valid after in-place writes: %v", err)
	}
	ms, _, _ := f.ReadSection(HTSectionMemberSlots)
	if binary.LittleEndian.Uint32(ms[2*SizeHTMemberSlot:]) != 4 || ms[2*SizeHTMemberSlot+17] != HTReachDown {
		t.Fatalf("slot 2 on disk: %x", ms[2*SizeHTMemberSlot:3*SizeHTMemberSlot])
	}
	ps, _, _ := f.ReadSection(HTSectionPoolSlots)
	if ps[16] != HTPoolUp || binary.LittleEndian.Uint64(ps[24:]) != 5 || binary.LittleEndian.Uint32(ps) != 2 {
		t.Fatalf("pool slot on disk: %x", ps[:SizeHTPoolSlot])
	}
}

func TestHealthWriterRejects(t *testing.T) {
	dir := t.TempDir()
	sec, err := BuildSecSnap(DefaultSecParams(), 1, "t", 0)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "x")
	if err := os.WriteFile(p, sec, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenHealthWriter(p); err == nil {
		t.Fatal("sec.snap opened as a health table")
	}
	if _, err := OpenHealthWriter(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing file opened")
	}
}
