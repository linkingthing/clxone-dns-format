package format

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
)

// Without rules sec.snap has only the nine base sections; with rules the
// eight rate limit sections are added, none of them required.
func TestRateSectionsOptional(t *testing.T) {
	p := DefaultSecParams()
	data, err := BuildSecSnap(p, 1, "t", 0)
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(data, func(m uint16) bool { return m == SecFormatMajor })
	if err != nil || len(f.Sections) != 9 {
		t.Fatalf("no rules: %v, %d sections", err, len(f.Sections))
	}
	p.RateLimits = &SecRateLimits{Rules: []RateRule{{RuleID: 1, QPS: 1, Mode: RateModePerIP, Action: DenyDrop,
		SrcKind: RateSrcNet, Nets: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}}}
	data, err = BuildSecSnap(p, 2, "t", 0)
	if err != nil {
		t.Fatal(err)
	}
	f, err = Parse(data, func(m uint16) bool { return m == SecFormatMajor })
	if err != nil || len(f.Sections) != 17 || f.Header.FormatMinor != SecFormatMinor {
		t.Fatalf("with rules: %v, %d sections, minor %d", err, len(f.Sections), f.Header.FormatMinor)
	}
	for _, s := range f.Sections {
		if s.ID >= SecSectionRateInfo && s.Flags&SectionRequired != 0 {
			t.Errorf("section %d is required", s.ID)
		}
	}
}

func TestCheckRateRule(t *testing.T) {
	ok := RateRule{RuleID: 1, QPS: 1, Mode: RateModeTotal, Action: DenyObserve, SrcKind: RateSrcAny, Domains: []string{"*.a.org"}}
	if err := CheckRateRule(&ok); err != nil {
		t.Fatal(err)
	}
	bad := []func(r *RateRule){
		func(r *RateRule) { r.RuleID = 0 },
		func(r *RateRule) { r.QPS = 0 },
		func(r *RateRule) { r.QPS = 1000001 },
		func(r *RateRule) { r.Mode = 3 },
		func(r *RateRule) { r.Action = DenyNXDOMAIN },
		func(r *RateRule) { r.SrcKind = 6 },
		func(r *RateRule) { r.Nets = []netip.Prefix{netip.MustParsePrefix("10.0.0.1/8")} },
		func(r *RateRule) { r.Domains = []string{"a.*.org"} },
		func(r *RateRule) { r.NotRegions = []uint32{7} }, // excluded regions only on a geo source
	}
	for i, f := range bad {
		r := ok
		f(&r)
		if CheckRateRule(&r) == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	p := DefaultSecParams()
	p.RateLimits = &SecRateLimits{Rules: make([]RateRule, RateMaxRules+1)}
	if _, err := BuildSecSnap(p, 1, "t", 0); err == nil {
		t.Error("too many rules accepted")
	}
}

// Geo source with excluded regions (5.1): the client is in a contained
// region and in none of the excluded ones; the excluded entries are RATE_GEO
// kind 3, after the operators.
func TestRateMatchNotRegions(t *testing.T) {
	rs := []RateRule{{RuleID: 1, QPS: 1, Mode: RateModePerIP, Action: DenyDrop, SrcKind: RateSrcRegion,
		Regions: []uint32{10}, NotRegions: []uint32{11, 12}}}
	for _, c := range []struct {
		regions [4]uint32
		want    int
	}{
		{[4]uint32{10, 13, 0, 0}, 1},
		{[4]uint32{10, 11, 0, 0}, 0},
		{[4]uint32{10, 13, 12, 0}, 0},
		{[4]uint32{11, 0, 0, 0}, 0},
		{[4]uint32{}, 0},
	} {
		if got := len(RateMatch(rs, RateQuery{Regions: c.regions, Name: "a.test"})); got != c.want {
			t.Errorf("%v: %d matches, want %d", c.regions, got, c.want)
		}
	}
	if err := CheckRateRule(&rs[0]); err != nil {
		t.Fatal(err)
	}
	p := DefaultSecParams()
	p.RateLimits = &SecRateLimits{Rules: rs}
	data, err := BuildSecSnap(p, 1, "t", 0)
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(data, func(m uint16) bool { return m == SecFormatMajor })
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range f.Sections {
		if s.ID != SecSectionRateGeo {
			continue
		}
		var kinds []byte
		for i := uint64(0); i < uint64(s.Count); i++ {
			kinds = append(kinds, data[s.Off+i*SizeSecRateGeo])
		}
		if !bytes.Equal(kinds, []byte{RateGeoRegion, RateGeoRegionNot, RateGeoRegionNot}) {
			t.Errorf("RATE_GEO kinds %v", kinds)
		}
	}
}

// RATE_RULE_NAMES (3.1): one 64-byte entry per rule, the name cut on a
// UTF-8 boundary to 63 bytes, the rest zero.
func TestRateRuleNames(t *testing.T) {
	long := strings.Repeat("限", 21) + "x" // 64 bytes: the last character does not fit
	p := DefaultSecParams()
	p.RateLimits = &SecRateLimits{Rules: []RateRule{
		{Name: "规则一", RuleID: 1, QPS: 1, Mode: RateModePerIP, Action: DenyDrop, SrcKind: RateSrcAny},
		{RuleID: 2, QPS: 1, Mode: RateModePerIP, Action: DenyDrop, SrcKind: RateSrcAny},
		{Name: long, RuleID: 3, QPS: 1, Mode: RateModePerIP, Action: DenyDrop, SrcKind: RateSrcAny},
		{Name: "x" + long, RuleID: 4, QPS: 1, Mode: RateModePerIP, Action: DenyDrop, SrcKind: RateSrcAny},
	}}
	data, err := BuildSecSnap(p, 1, "t", 0)
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(data, func(m uint16) bool { return m == SecFormatMajor })
	if err != nil {
		t.Fatal(err)
	}
	var sec *Section
	for i := range f.Sections {
		if f.Sections[i].ID == SecSectionRateRuleNames {
			sec = &f.Sections[i]
		}
	}
	if sec == nil || sec.Stride != SizeSecRateRuleName || sec.Count != 4 || sec.Flags&SectionRequired != 0 {
		t.Fatalf("section: %+v", sec)
	}
	want := []string{"规则一", "", strings.Repeat("限", 21), "x" + strings.Repeat("限", 20)}
	for i, w := range want {
		e := data[sec.Off+uint64(i)*SizeSecRateRuleName:][:SizeSecRateRuleName]
		n := bytes.IndexByte(e, 0)
		if n < 0 || string(e[:n]) != w || !bytes.Equal(e[n:], make([]byte, SizeSecRateRuleName-n)) {
			t.Errorf("rule %d: %q, want %q", i, e, w)
		}
	}
}

func TestTruncUTF8(t *testing.T) {
	for _, c := range []struct {
		in   string
		max  int
		want string
	}{
		{"abc", 3, "abc"}, {"abcd", 3, "abc"}, {"a限", 3, "a"}, {"a限", 4, "a限"}, {"限限", 5, "限"},
		{"ab\x00cd", 63, "ab"}, {"", 63, ""}, {"\x80\x80\x80\x80", 2, ""}, {"ab限", 2, "ab"},
	} {
		if got := TruncUTF8(c.in, c.max); got != c.want {
			t.Errorf("TruncUTF8(%q, %d) = %q, want %q", c.in, c.max, got, c.want)
		}
	}
}
