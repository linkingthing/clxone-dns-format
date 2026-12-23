package format

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestNameToWire(t *testing.T) {
	w, err := NameToWire("WWW.Example.com.")
	if err != nil || !bytes.Equal(w, []byte("\x03www\x07example\x03com\x00")) {
		t.Fatalf("wire %q err %v", w, err)
	}
	for _, bad := range []string{"", ".", "a..b", strings.Repeat("a", 64) + ".com", "中文.com", "a b.com"} {
		if _, err := NameToWire(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	long := strings.Repeat(strings.Repeat("a", 63)+".", 4) // 4*64 + 1 = 257 bytes
	if _, err := NameToWire(long); err == nil {
		t.Error("257-byte name accepted")
	}
	ok := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("a", 61) // 255 bytes
	if _, err := NameToWire(ok); err != nil {
		t.Errorf("255-byte name rejected: %v", err)
	}
}

func TestFNVSeed(t *testing.T) {
	// Seed 0 is the standard FNV-1a 64; known value for "a".
	if h := fnv1a64(0, []byte("a")); h != 0xaf63dc4c8601ec8c {
		t.Fatalf("fnv1a64(a) = %#x", h)
	}
	if fnv1a64(1, []byte("a")) == fnv1a64(0, []byte("a")) {
		t.Fatal("seed ignored")
	}
}

func TestCheckTsigRule(t *testing.T) {
	good := TsigRule{ID: 1, Conds: []TsigCond{{Label: 1, Op: TsigOpPrefix, Text: "x"}}}
	if err := CheckTsigRule(&good); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(r *TsigRule){
		"id0":       func(r *TsigRule) { r.ID = 0 },
		"no conds":  func(r *TsigRule) { r.Conds = nil },
		"9 conds":   func(r *TsigRule) { r.Conds = make([]TsigCond, 9) },
		"7 qtypes":  func(r *TsigRule) { r.Qtypes = []uint16{1, 2, 3, 4, 5, 6, 7} },
		"dup qtype": func(r *TsigRule) { r.Qtypes = []uint16{1, 1} },
		"qtype 0":   func(r *TsigRule) { r.Qtypes = []uint16{0} },
		"op 0":      func(r *TsigRule) { r.Conds[0].Op = 0 },
		"op 6":      func(r *TsigRule) { r.Conds[0].Op = 6 },
		"charset":   func(r *TsigRule) { r.Conds[0].Charset = 6 },
		"no text":   func(r *TsigRule) { r.Conds[0].Text = "" },
		"text 64":   func(r *TsigRule) { r.Conds[0].Text = strings.Repeat("a", 64) },
		"none+text": func(r *TsigRule) { r.Conds[0].Op = TsigOpNone },
		"min>max":   func(r *TsigRule) { r.Conds[0].MinLen, r.Conds[0].MaxLen = 5, 4 },
	}
	for name, edit := range bad {
		r := good
		r.Conds = append([]TsigCond(nil), good.Conds...)
		edit(&r)
		if err := CheckTsigRule(&r); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestParseBuiltinRules(t *testing.T) {
	raw, err := os.ReadFile("../../tools/tunnel_sig/builtin_rules.json")
	if err != nil {
		t.Skip("builtin_rules.json not found:", err)
	}
	v, rules, err := ParseTsigRules(raw)
	if err != nil || v < 1 || len(rules) != 19 {
		t.Fatalf("version %d, %d rules, err %v", v, len(rules), err)
	}
	for i := range rules {
		if err := CheckTsigRule(&rules[i]); err != nil {
			t.Errorf("built-in rule fails the generation check: %v", err)
		}
	}
	if _, _, err := ParseTsigRules([]byte(`{"rules":[{"id":1,"conds":[{"op":"regex"}]}]}`)); err == nil {
		t.Error("unknown op accepted")
	}
}

func TestParsePSL(t *testing.T) {
	in := "// comment\n\ncom\n*.ck\n!www.ck\n公司.cn\nfoo.com extra\n"
	rules, warn, err := ParsePSL(strings.NewReader(in))
	if err != nil || len(warn) != 0 {
		t.Fatalf("err %v warn %v", err, warn)
	}
	want := []PSLRule{{"com", PSLNormal}, {"ck", PSLWildcard}, {"www.ck", PSLException},
		{"xn--55qx5d.cn", PSLNormal}, {"foo.com", PSLNormal}}
	if len(rules) != len(want) {
		t.Fatalf("rules %+v", rules)
	}
	for i := range want {
		if rules[i] != want[i] {
			t.Errorf("rule %d = %+v, want %+v", i, rules[i], want[i])
		}
	}
}

func TestBuildDomainLibMerge(t *testing.T) {
	lib := &DomainLib{
		Categories: []DLCategory{{ID: 1, Name: "m", Malicious: true}},
		Names: []DLName{
			{Name: "a.com", Category: 1}, {Name: "A.COM.", Exempt: ModDDoS}, {Name: "a.com", Exempt: ModCache},
			{Name: "*.a.com", Category: 1}, {Name: "b.com", Category: 1}, {Name: "b.com", Category: 2},
		},
	}
	data, warn, err := BuildDomainLib(lib, 1, "t")
	if err != nil {
		t.Fatal(err)
	}
	if len(warn) != 1 || !strings.Contains(warn[0], "b.com") {
		t.Errorf("warnings %v", warn)
	}
	f, err := Parse(data, func(m uint16) bool { return m == 1 })
	if err != nil {
		t.Fatal(err)
	}
	ents, s, _ := f.ReadSection(DLSectionEntries)
	// a.com (exact), *.a.com (wild), b.com: three entries.
	if s.Count != 3 || s.Stride != SizeDLEntry {
		t.Fatalf("entries %+v", s)
	}
	if ents[0] != 1 || ents[2] != ModDDoS|ModCache {
		t.Errorf("a.com entry %v", ents[:8])
	}
	if _, s, _ := f.ReadSection(DLSectionExactIndex); s.Count != 4 { // 2 names -> 4 slots
		t.Errorf("exact slots %d", s.Count)
	}
	if _, _, err := f.ReadSection(DLSectionTsigRules); err == nil {
		t.Error("rule section present without rules")
	}
}

// P2-5: the 1..63 text length check applies to the lower-cased text that is
// encoded (Unicode lower-casing can grow the byte count, e.g. U+023A).
func TestCheckTsigRuleLengthAfterLower(t *testing.T) {
	r := TsigRule{ID: 1, Conds: []TsigCond{{Label: 1, Op: TsigOpPrefix, Text: strings.Repeat("Ⱥ", 22)}}}
	if n := len(r.Conds[0].Text); n > 63 {
		t.Fatalf("fixture too long: %d bytes", n)
	}
	if err := CheckTsigRule(&r); err == nil {
		t.Fatal("text growing past 63 bytes when lower-cased accepted")
	}
	lib := &DomainLib{TsigRules: []TsigRule{r}}
	data, warn, err := BuildDomainLib(lib, 1, "t")
	if err != nil {
		t.Fatal(err)
	}
	if len(warn) != 1 || !strings.Contains(warn[0], "text length") {
		t.Fatalf("warnings: %v", warn)
	}
	f, err := Parse(data, func(m uint16) bool { return m == 1 })
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.ReadSection(DLSectionTsigRules); err == nil {
		t.Fatal("rule section present after skipping the bad rule")
	}
}
