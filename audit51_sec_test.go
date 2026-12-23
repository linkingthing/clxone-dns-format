package format

import (
	"net/netip"
	"testing"
)

// P2-1: EncodeSecEcsSources rejects what NewSecEcsSource rejects: family,
// IPv4 ::ffff: prefix, prefix length and host bits.
func TestEncodeSecEcsSourcesRejectsBadElements(t *testing.T) {
	good, err := NewSecEcsSource(netip.MustParseAddr("192.0.2.0"), 24)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := EncodeSecEcsSources([]SecEcsSource{good}); err != nil {
		t.Fatalf("good element rejected: %v", err)
	}
	var v6bad SecEcsSource
	if _, err := EncodeSecEcsSources([]SecEcsSource{v6bad}); err == nil {
		t.Fatal("zero element accepted")
	}
	v6good, err := NewSecEcsSource(netip.MustParseAddr("2001:db8::"), 64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := EncodeSecEcsSources([]SecEcsSource{v6good}); err != nil {
		t.Fatalf("good IPv6 element rejected: %v", err)
	}
	v6host := v6good
	v6host.Addr[15] = 1
	cases := map[string]SecEcsSource{
		"family":        {Family: 5, PrefixLen: 8},
		"v4 not mapped": {Family: 4, PrefixLen: 24, Addr: [16]byte{0x20, 0x01, 0x0d, 0xb8}},
		"prefix 0":      {Family: 4, PrefixLen: 0, Addr: good.Addr},
		"prefix 33":     {Family: 4, PrefixLen: 33, Addr: good.Addr},
		"host bits v4":  {Family: 4, PrefixLen: 24, Addr: [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1}},
		"host bits v6":  v6host,
		"prefix 129":    {Family: 6, PrefixLen: 129, Addr: v6good.Addr},
	}
	for name, e := range cases {
		if _, err := EncodeSecEcsSources([]SecEcsSource{e}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// P2-2: EncodeSecParams validates ExemptNets like IP_LISTS (family, IPv4
// ::ffff: prefix, prefix length, host bits, modules) and caps the count.
func TestEncodeSecParamsRejectsBadExemptNets(t *testing.T) {
	good := SecExemptNet{Family: 4, PrefixLen: 8, Modules: ModDDoS, Addr: [16]byte{10: 0xff, 11: 0xff, 12: 10}}
	p := DefaultSecParams()
	p.ExemptNets = []SecExemptNet{good}
	if _, err := EncodeSecParams(p); err != nil {
		t.Fatalf("good exempt net rejected: %v", err)
	}
	good6 := SecExemptNet{Family: 6, PrefixLen: 64, Modules: ModDDoS,
		Addr: [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}}
	p.ExemptNets = []SecExemptNet{good6}
	if _, err := EncodeSecParams(p); err != nil {
		t.Fatalf("good IPv6 exempt net rejected: %v", err)
	}
	// The management accepts /0 (0.0.0.0/0, ::/0); it is a valid exemption.
	for _, e := range []SecExemptNet{
		{Family: 4, PrefixLen: 0, Modules: ModDDoS, Addr: [16]byte{10: 0xff, 11: 0xff}},
		{Family: 6, PrefixLen: 0, Modules: ModDDoS},
	} {
		p.ExemptNets = []SecExemptNet{e}
		if _, err := EncodeSecParams(p); err != nil {
			t.Fatalf("prefix 0 exempt net rejected: %v", err)
		}
	}
	v6host := good6
	v6host.Addr[15] = 1
	v4host := good
	v4host.Addr[15] = 1
	cases := map[string]SecExemptNet{
		"family":        {Family: 5, PrefixLen: 8, Modules: ModDDoS, Addr: good.Addr},
		"v4 not mapped": {Family: 4, PrefixLen: 24, Modules: ModDDoS, Addr: [16]byte{0x20, 0x01, 0x0d, 0xb8}},
		"prefix 0 host": {Family: 4, PrefixLen: 0, Modules: ModDDoS, Addr: good.Addr},
		"prefix 33":     {Family: 4, PrefixLen: 33, Modules: ModDDoS, Addr: good.Addr},
		"host bits v4":  v4host,
		"host bits v6":  v6host,
		"prefix 129":    {Family: 6, PrefixLen: 129, Modules: ModDDoS, Addr: good6.Addr},
		"modules 0":     {Family: 4, PrefixLen: 8, Modules: 0, Addr: good.Addr},
	}
	for name, e := range cases {
		p.ExemptNets = []SecExemptNet{e}
		if _, err := EncodeSecParams(p); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	p.ExemptNets = make([]SecExemptNet, IPListMaxEntries+1)
	for i := range p.ExemptNets {
		p.ExemptNets[i] = good
	}
	if _, err := EncodeSecParams(p); err == nil {
		t.Error("over-limit ExemptNets accepted")
	}
}
