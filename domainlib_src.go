package format

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"golang.org/x/net/idna"
)

// Readers for the two built-in inputs of domainlib.snap: the tunnel
// signature library (next/tools/tunnel_sig/builtin_rules.json) and the
// public suffix list (public_suffix_list.dat). The agent embeds both.

var tsigOps = map[string]uint8{
	"equal": TsigOpEqual, "prefix": TsigOpPrefix, "suffix": TsigOpSuffix, "substr": TsigOpSubstr, "none": TsigOpNone,
}

type tsigFile struct {
	Version int `json:"version"`
	Rules   []struct {
		ID     uint32   `json:"id"`
		Tool   string   `json:"tool"`
		Source string   `json:"source"`
		Qtypes []uint16 `json:"qtypes"`
		Conds  []struct {
			Label   uint8  `json:"label"`
			Op      string `json:"op"`
			Text    string `json:"text"`
			Charset uint8  `json:"charset"`
			MinLen  uint8  `json:"min_len"`
			MaxLen  uint8  `json:"max_len"`
		} `json:"conds"`
	} `json:"rules"`
}

// ParseTsigRules reads builtin_rules.json. An unknown op name is an error:
// the file ships with the agent, so it is fixed at build time, not skipped.
func ParseTsigRules(data []byte) (version int, rules []TsigRule, err error) {
	var f tsigFile
	if err := json.Unmarshal(data, &f); err != nil {
		return 0, nil, fmt.Errorf("tunnel signatures: %w", err)
	}
	for _, r := range f.Rules {
		tr := TsigRule{ID: r.ID, Tool: r.Tool, Source: r.Source, Qtypes: r.Qtypes}
		for _, c := range r.Conds {
			op, ok := tsigOps[c.Op]
			if !ok {
				return 0, nil, fmt.Errorf("tunnel signature %d: unknown op %q", r.ID, c.Op)
			}
			tr.Conds = append(tr.Conds, TsigCond{Label: c.Label, Op: op, Charset: c.Charset,
				MinLen: c.MinLen, MaxLen: c.MaxLen, Text: c.Text})
		}
		rules = append(rules, tr)
	}
	return f.Version, rules, nil
}

// ParsePSL reads public_suffix_list.dat (ICANN and PRIVATE sections). Rules
// are converted to A-labels; rules that cannot be converted are returned as
// warnings.
func ParsePSL(r io.Reader) ([]PSLRule, []string, error) {
	var rules []PSLRule
	var warn []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		name := strings.Fields(line)[0]
		kind := PSLNormal
		switch {
		case strings.HasPrefix(name, "!"):
			kind, name = PSLException, name[1:]
		case strings.HasPrefix(name, "*."):
			kind, name = PSLWildcard, name[2:]
		}
		a, err := idna.Lookup.ToASCII(name)
		if err != nil || strings.Contains(a, "*") {
			warn = append(warn, fmt.Sprintf("public suffix rule %q skipped", line))
			continue
		}
		rules = append(rules, PSLRule{Name: strings.ToLower(a), Kind: kind})
	}
	return rules, warn, sc.Err()
}
