package format

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

// Type 9 (04 8.3, state.dat 7.3): len 1360 covers the candidate list at
// 592..848, the GLSB domain's own name at 848..1104 and the candidate pool
// list at 1104..1360; the common qname is the actual query name (an alias
// when queried through one); a len of 848 would hide the domain name.
func TestSchedChangeDecode(t *testing.T) {
	if EventLen(EventTypeSchedChange) != 1360 || EventSchedCandsOff+EventSchedCandsSize != 848 ||
		EventSchedGlsbDomainOff != 848 || EventSchedGlsbDomainOff+EventSchedGlsbDomainSize != 1104 ||
		EventSchedPoolsOff != 1104 || EventSchedPoolsOff+EventSchedPoolsSize != 1360 {
		t.Fatalf("EventLen(9) = %d, want 1360", EventLen(9))
	}
	var e STEvent
	e.Type, e.Len, e.RuleID = 9, EventLen(9), 8
	w, _ := NameToWire("alias.a.com")
	e.Data[4] = byte(len(w))
	copy(e.Data[24:], w)
	own, _ := NameToWire("www.a.com")
	copy(e.Data[EventSchedGlsbDomainOff:], own)
	d := e.Data[:]
	le := binary.LittleEndian
	d[EventSchedKindOff], d[EventSchedKeyFamilyOff], d[EventSchedKeyPrefixOff], d[EventSchedCandWrittenOff] = 2, 4, 24, 2
	le.PutUint32(d[EventSchedChangedOff:], EventSchedChangedSet|EventSchedChangedHealth)
	le.PutUint32(d[EventSchedSwitchesOff:], 3)
	le.PutUint32(d[EventSchedBeforePoolOff:], 11)
	le.PutUint32(d[EventSchedAfterPoolOff:], 12)
	le.PutUint32(d[EventSchedPoolRuleOff:], 7)
	copy(d[EventSchedBeforeOff:], []byte{1, 1, 2, 0})
	copy(d[EventSchedAfterOff:], []byte{4, 0, 0, 2})
	le.PutUint16(d[EventSchedCandTotalOff:], 5)
	d[EventSchedBeforeWhyOff], d[EventSchedAfterWhyOff] = 0, 6
	a := netip.MustParseAddr("::ffff:10.1.2.0").As16()
	copy(d[EventSchedKeySubnetOff:], a[:])
	le.PutUint32(d[EventSchedHeldSOff:], 42)
	d[328] = 0 // former via_alias: reserved, written 0
	copy(d[EventViewOff:], "v1")
	copy(d[EventSchedPoolNameOff:], "池 X")
	copy(d[EventSchedPoolRuleName:], "P3")
	copy(d[EventSchedMemberRuleName:], "M8")
	copy(d[EventSchedCandsOff:], "10.0.0.1:80, 10.0.0.2:80")
	d[EventSchedPoolWrittenOff] = 2
	le.PutUint16(d[EventSchedPoolTotalOff:], 3)
	copy(d[EventSchedPoolsOff:], "池 X, pool Y")
	c, ok := e.SchedChange()
	if !ok || c.QName != "alias.a.com" || c.GlsbDomain != "www.a.com" || c.Kind != 2 ||
		c.KeySubnet != netip.MustParsePrefix("10.1.2.0/24") ||
		c.Changed != 0x90 || c.Switches != 3 || c.PoolRuleID != 7 || c.MemberRuleID != 8 || c.HeldS != 42 ||
		c.Before != (SchedDecision{1, 1, 2, 0, 0, 11}) || c.After != (SchedDecision{4, 0, 0, 2, 6, 12}) ||
		c.CandTotal != 5 || c.CandWritten != 2 || c.View != "v1" || c.Pool != "池 X" || c.PoolRule != "P3" ||
		c.MemberRule != "M8" || len(c.Candidates) != 2 || c.Candidates[1] != "10.0.0.2:80" ||
		c.PoolWritten != 2 || c.PoolTotal != 3 || len(c.Pools) != 2 || c.Pools[0] != "池 X" || c.Pools[1] != "pool Y" {
		t.Errorf("decoded %+v", c)
	}
	// A short len (the old 1104) hides the candidate pool list.
	e.Len = 1104
	if c, _ = e.SchedChange(); c.Pools != nil || c.PoolWritten != 0 || c.PoolTotal != 0 {
		t.Errorf("len 1104 pool list: %+v", c)
	}
	e.Len = EventLen(EventTypeSchedChange)
	// a full candidate field (no NUL) stays inside data
	for i := 0; i < EventSchedCandsSize; i++ {
		d[EventSchedCandsOff+i] = 'x'
	}
	if c, _ = e.SchedChange(); len(c.Candidates) != 1 || len(c.Candidates[0]) != 256 {
		t.Errorf("full candidate field: %d", len(c.Candidates[0]))
	}
	// Queried by its own name: qname and glsb_domain are the same.
	var ownEv STEvent
	ownEv.Type, ownEv.Len = 9, EventLen(9)
	w2, _ := NameToWire("www.a.com")
	ownEv.Data[4] = byte(len(w2))
	copy(ownEv.Data[24:], w2)
	copy(ownEv.Data[EventSchedGlsbDomainOff:], w2)
	if c, ok = ownEv.SchedChange(); !ok || c.QName != "www.a.com" || c.GlsbDomain != "www.a.com" || c.QName != c.GlsbDomain {
		t.Errorf("own-name decode: %+v", c)
	}
	// A len short of 848 hides the domain name.
	ownEv.Len = 848
	if c, _ = ownEv.SchedChange(); c.GlsbDomain != "" || c.QName != "www.a.com" {
		t.Errorf("len 848: qname %q glsb_domain %q", c.QName, c.GlsbDomain)
	}
	if _, ok := (&STEvent{Type: 2}).SchedChange(); ok {
		t.Error("type 2 decoded as type 9")
	}
}

func TestSchedKeySubnet(t *testing.T) {
	for _, c := range []struct {
		a    string
		ecs  int
		want string
	}{
		{"10.1.2.77", -1, "10.1.2.0/24"},
		{"10.1.2.77", 20, "10.1.0.0/20"},
		{"10.1.2.77", 32, "10.1.2.0/24"},
		{"::ffff:10.1.2.77", -1, "10.1.2.0/24"},
		{"2001:db8:1:2345::1", -1, "2001:db8:1:2300::/56"},
		{"2001:db8:1:2345::1", 48, "2001:db8:1::/48"},
		{"2001:db8:1:2345::1", 64, "2001:db8:1:2300::/56"},
	} {
		if got := SchedKeySubnet(netip.MustParseAddr(c.a), c.ecs); got.String() != c.want {
			t.Errorf("SchedKeySubnet(%s, %d) = %v, want %s", c.a, c.ecs, got, c.want)
		}
	}
}
