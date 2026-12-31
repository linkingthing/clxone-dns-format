package format

import (
	"net/netip"
	"strings"
	"testing"
)

// Stable numbers are assigned by the management side (00_common.md 8.1):
// BuildGlsb and BuildSecSnap refuse a snapshot with a missing (0) or
// repeated stable number, naming the kind and value.
func TestGlsbStableIDMissing(t *testing.T) {
	rule := func(id uint32, cond GlsbCond) GlsbTopoRule {
		return GlsbTopoRule{StableID: id, Weight: 1, Seq: 1, Name: "r",
			Src: []GlsbCond{{Kind: GlsbCondNet, Nets: []GlsbNet{{Prefix: netip.MustParsePrefix("10.0.0.0/8")}}}},
			Dst: []GlsbCond{cond}}
	}
	poolCond := GlsbCond{Kind: GlsbCondPool, IDs: []uint32{1}}
	dcCond := GlsbCond{Kind: GlsbCondDataCenter, IDs: []uint32{0}}
	cases := []struct {
		name string
		mut  func(s *GlsbSnapshot)
		want string
	}{
		{"domain", func(s *GlsbSnapshot) { s.Domains[0].StableID = 0 }, `domain "a.example.com": stable id is 0`},
		{"pool", func(s *GlsbSnapshot) { s.Pools[0].StableID = 0 }, `pool "pool-a": stable id is 0`},
		{"service", func(s *GlsbSnapshot) { s.Services[0].StableID = 0 }, `service "web-1": stable id is 0`},
		{"record", func(s *GlsbSnapshot) { s.Records[0].StableID = 0 }, `record "198.51.100.7": stable id is 0`},
		{"topology group", func(s *GlsbSnapshot) {
			s.TopoGroups = []GlsbTopoGroup{{StableID: 0, Name: "g", Rules: []GlsbTopoRule{rule(3, poolCond)}}}
		}, `topology group "g": stable id is 0`},
		{"topology rule", func(s *GlsbSnapshot) {
			s.TopoGroups = []GlsbTopoGroup{{StableID: 2, Name: "g", Rules: []GlsbTopoRule{rule(0, poolCond)}}}
		}, `topology rule "r": stable id is 0`},
		{"data center condition", func(s *GlsbSnapshot) {
			s.TopoGroups = []GlsbTopoGroup{{StableID: 2, Name: "g", Rules: []GlsbTopoRule{rule(3, dcCond)}}}
		}, `topology rule "r": data center stable id is 0`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := namesSnapshot()
			c.mut(s)
			_, _, err := BuildGlsb(s, 42, "test", 0)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
		})
	}
}

func TestGlsbStableIDDuplicate(t *testing.T) {
	none := GlsbAlgSet{Primary: 2, TopoGroup: NoRow}
	rule := func(id uint32) GlsbTopoRule {
		return GlsbTopoRule{StableID: id, Weight: 1, Seq: 1, Name: "r",
			Src: []GlsbCond{{Kind: GlsbCondNet, Nets: []GlsbNet{{Prefix: netip.MustParsePrefix("10.0.0.0/8")}}}},
			Dst: []GlsbCond{{Kind: GlsbCondPool, IDs: []uint32{1}}}}
	}
	cases := []struct {
		name string
		mut  func(s *GlsbSnapshot)
		want string
	}{
		{"domain", func(s *GlsbSnapshot) { s.Domains[1].StableID = 7 },
			`domain "b.example.com": stable id 7 used twice`},
		{"disabled domain", func(s *GlsbSnapshot) {
			s.DisabledDomains = []GlsbDisabledDomain{{StableID: 7, RRType: 28, Name: "off.example.com"}}
		}, `disabled domain "off.example.com": stable id 7 used twice`},
		{"pool", func(s *GlsbSnapshot) {
			s.Pools = append(s.Pools, GlsbPool{StableID: 1, Name: "pool-b", RRType: 1, Alg: none,
				Members: []GlsbMember{{Kind: GlsbMemberService, Target: 0, Weight: 1}}})
		}, `pool "pool-b": stable id 1 used twice`},
		{"service", func(s *GlsbSnapshot) { s.Services[1].StableID = 5 },
			`service "web-2": stable id 5 used twice`},
		{"record", func(s *GlsbSnapshot) {
			s.Records = append(s.Records, GlsbRecord{StableID: 6, RRType: 1, Rdata: []byte{198, 51, 100, 8},
				Addr: netip.MustParseAddr("198.51.100.8"), Text: "198.51.100.8"})
		}, `record "198.51.100.8": stable id 6 used twice`},
		{"topology group", func(s *GlsbSnapshot) {
			s.TopoGroups = []GlsbTopoGroup{{StableID: 2, Name: "g1", Rules: []GlsbTopoRule{rule(3)}},
				{StableID: 2, Name: "g2", Rules: []GlsbTopoRule{rule(4)}}}
		}, `topology group "g2": stable id 2 used twice`},
		{"topology rule", func(s *GlsbSnapshot) {
			s.TopoGroups = []GlsbTopoGroup{{StableID: 2, Name: "g1", Rules: []GlsbTopoRule{rule(3)}},
				{StableID: 4, Name: "g2", Rules: []GlsbTopoRule{rule(3)}}}
		}, `topology rule "r": stable id 3 used twice`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := namesSnapshot()
			c.mut(s)
			_, _, err := BuildGlsb(s, 42, "test", 0)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want %q", err, c.want)
			}
		})
	}
}

// Records from a record-mode domain and from a pool member share one number
// space (both are the record kind): the same number twice is refused.
func TestGlsbStableIDDuplicateRecordSources(t *testing.T) {
	s := namesSnapshot()
	// Pool member record (MX) and domain record with one number.
	s.Pools = append(s.Pools, GlsbPool{StableID: 2, Name: "pool-mx", RRType: 15,
		Alg:     GlsbAlgSet{Primary: 2, TopoGroup: NoRow},
		Members: []GlsbMember{{Kind: GlsbMemberRecord, Target: 1, Weight: 1}}})
	s.Records = append(s.Records, GlsbRecord{StableID: 6, RRType: 15,
		Rdata: []byte{0, 10, 2, 'm', 'x', 0}, Text: "10 mx.example.com"})
	_, _, err := BuildGlsb(s, 42, "test", 0)
	if err == nil || !strings.Contains(err.Error(), "record \"10 mx.example.com\": stable id 6 used twice") {
		t.Fatalf("error %v, want duplicate record number", err)
	}
}

// A disabled domain with stable id 0 is still left out with a warning by the
// disabled name index, not a build error.
func TestGlsbDisabledDomainZeroStillWarn(t *testing.T) {
	s := namesSnapshot()
	s.DisabledDomains = []GlsbDisabledDomain{{StableID: 0, RRType: 1, Name: "noid.example.com"}}
	_, warn, err := BuildGlsb(s, 42, "test", 0)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(warn, "\n"), "stable id 0") {
		t.Fatalf("warnings %v, want stable id 0", warn)
	}
}

func TestSecRateRuleStableID(t *testing.T) {
	p := DefaultSecParams()
	rule := RateRule{QPS: 1, Mode: RateModePerIP, Action: DenyDrop, SrcKind: RateSrcAny}
	rule.RuleID = 0
	p.RateLimits = &SecRateLimits{Rules: []RateRule{rule}}
	if _, err := BuildSecSnap(p, 1, "t", 0); err == nil || !strings.Contains(err.Error(), "id 0") {
		t.Fatalf("missing rule id: %v", err)
	}
	rule.RuleID = 4
	p.RateLimits = &SecRateLimits{Rules: []RateRule{rule, rule}}
	if _, err := BuildSecSnap(p, 1, "t", 0); err == nil || !strings.Contains(err.Error(), "stable id 4 used twice") {
		t.Fatalf("duplicate rule id: %v", err)
	}
}

// Different kinds have separate number spaces: a topology group and a rule
// (or a pool and a service) may carry the same number.
func TestGlsbStableIDKindsIndependent(t *testing.T) {
	s := namesSnapshot()
	s.Pools[0].StableID = 5 // same number as service "web-1"
	s.TopoGroups = []GlsbTopoGroup{{StableID: 3, Name: "g", Rules: []GlsbTopoRule{{
		StableID: 3, Weight: 1, Seq: 1, Name: "r",
		Src: []GlsbCond{{Kind: GlsbCondNet, Nets: []GlsbNet{{Prefix: netip.MustParsePrefix("10.0.0.0/8")}}}},
		Dst: []GlsbCond{{Kind: GlsbCondPool, IDs: []uint32{5}}}}}}}
	if _, _, err := BuildGlsb(s, 42, "test", 0); err != nil {
		t.Fatal(err)
	}
}
