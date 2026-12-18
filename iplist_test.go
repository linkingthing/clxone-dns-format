package format

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"unsafe"
)

func TestSecIPListLayout(t *testing.T) {
	var e SecIPList
	if unsafe.Sizeof(e) != SizeSecIPList || binary.Size(e) != SizeSecIPList {
		t.Fatalf("size %d / %d, want %d", unsafe.Sizeof(e), binary.Size(e), SizeSecIPList)
	}
	if unsafe.Offsetof(e.BanUntilMs) != 8 || unsafe.Offsetof(e.Addr) != 16 || unsafe.Offsetof(e.Kind) != 1 ||
		unsafe.Offsetof(e.PrefixLen) != 2 {
		t.Fatal("offsets differ from struct sec_ip_list")
	}
}

func TestNewSecIPList(t *testing.T) {
	e, err := NewSecIPListAddr(netip.MustParseAddr("10.1.2.3"), IPListManualBan, 1234)
	if err != nil || e.Family != 4 || e.Kind != IPListManualBan || e.BanUntilMs != 1234 || e.PrefixLen != 32 ||
		e.Addr != netip.MustParseAddr("::ffff:10.1.2.3").As16() || e.IP() != netip.MustParseAddr("10.1.2.3") {
		t.Fatalf("v4: %+v %v", e, err)
	}
	// mapped is IPv4; the end is only kept for a manual ban
	e, err = NewSecIPListAddr(netip.MustParseAddr("::ffff:10.1.2.3"), IPListBlack, 99)
	if err != nil || e.Family != 4 || e.BanUntilMs != 0 || e.PrefixLen != 32 {
		t.Fatalf("mapped: %+v %v", e, err)
	}
	e, err = NewSecIPListAddr(netip.MustParseAddr("2001:db8::1"), IPListWhite, 0)
	if err != nil || e.Family != 6 || e.IP() != netip.MustParseAddr("2001:db8::1") || e.PrefixLen != 128 {
		t.Fatalf("v6: %+v %v", e, err)
	}
	// networks
	e, err = NewSecIPList(netip.MustParseAddr("10.1.0.0"), 16, IPListBlack, 0)
	if err != nil || e.Family != 4 || e.PrefixLen != 16 || e.Prefix() != netip.MustParsePrefix("10.1.0.0/16") {
		t.Fatalf("v4 net: %+v %v", e, err)
	}
	e, err = NewSecIPList(netip.MustParseAddr("::ffff:128.0.0.0"), 1, IPListWhite, 0)
	if err != nil || e.Family != 4 || e.PrefixLen != 1 {
		t.Fatalf("mapped net: %+v %v", e, err)
	}
	e, err = NewSecIPList(netip.MustParseAddr("2001:db8::"), 32, IPListManualBan, 5)
	if err != nil || e.Family != 6 || e.PrefixLen != 32 || e.BanUntilMs != 5 {
		t.Fatalf("v6 net: %+v %v", e, err)
	}
	for _, c := range []struct {
		a    netip.Addr
		plen uint8
		kind uint8
	}{
		{netip.Addr{}, 32, IPListBlack},
		{netip.MustParseAddr("fe80::1%eth0"), 128, IPListBlack},
		{netip.MustParseAddr("10.0.0.1"), 32, 0},
		{netip.MustParseAddr("10.0.0.1"), 32, 4},
		{netip.MustParseAddr("10.0.0.0"), 0, IPListBlack},
		{netip.MustParseAddr("10.0.0.0"), 33, IPListBlack},
		{netip.MustParseAddr("::ffff:10.0.0.0"), 120, IPListBlack}, // an IPv4 length is wanted
		{netip.MustParseAddr("2001:db8::"), 129, IPListBlack},
		{netip.MustParseAddr("10.0.0.1"), 24, IPListBlack},    // host bits
		{netip.MustParseAddr("2001:db8::1"), 64, IPListWhite}, // host bits
		{netip.MustParseAddr("128.0.0.0"), 0, IPListWhite},
		{netip.MustParseAddr("0.0.0.0"), 0, IPListWhite}, // /0 is not allowed, even without host bits
		{netip.MustParseAddr("::"), 0, IPListBlack},
	} {
		if _, err := NewSecIPList(c.a, c.plen, c.kind, 0); err == nil {
			t.Errorf("%v/%d kind %d accepted", c.a, c.plen, c.kind)
		}
	}
	// out of range is reported as such (not as host bits)
	for _, c := range []struct {
		a    string
		plen uint8
	}{{"0.0.0.0", 0}, {"::", 0}, {"10.0.0.0", 33}, {"::ffff:10.0.0.0", 120}, {"2001:db8::", 129}} {
		if _, err := NewSecIPList(netip.MustParseAddr(c.a), c.plen, IPListBlack, 0); err == nil ||
			!strings.Contains(err.Error(), "out of range") {
			t.Errorf("%s/%d: %v", c.a, c.plen, err)
		}
	}
	if _, err := NewSecIPListAddr(netip.Addr{}, IPListBlack, 0); err == nil {
		t.Error("invalid address accepted")
	}
}

func TestEncodeSecIPLists(t *testing.T) {
	a, _ := NewSecIPListAddr(netip.MustParseAddr("10.0.0.1"), IPListManualBan, 0x0102030405060708)
	b, _ := NewSecIPList(netip.MustParseAddr("2001:db8::"), 48, IPListWhite, 0)
	img, err := EncodeSecIPLists([]SecIPList{a, b})
	if err != nil || len(img) != 2*SizeSecIPList {
		t.Fatal(len(img), err)
	}
	want := make([]byte, 32)
	want[0], want[1], want[2] = 4, IPListManualBan, 32
	binary.LittleEndian.PutUint64(want[8:], 0x0102030405060708)
	want[26], want[27] = 0xff, 0xff
	want[28], want[31] = 10, 1
	if !bytes.Equal(img[:32], want) || img[32] != 6 || img[33] != IPListWhite || img[34] != 48 || img[48] != 0x20 || img[63] != 0 {
		t.Fatalf("image %x", img)
	}
	bad := a
	bad.Addr[10] = 0 // IPv4 not mapped
	if _, err := EncodeSecIPLists([]SecIPList{bad}); err == nil {
		t.Error("unmapped IPv4 accepted")
	}
	bad = a
	bad.Family = 5
	if _, err := EncodeSecIPLists([]SecIPList{bad}); err == nil {
		t.Error("family 5 accepted")
	}
	for _, c := range []struct {
		name string
		edit func(e *SecIPList)
	}{
		{"prefix 0", func(e *SecIPList) { e.PrefixLen = 0 }},
		{"v4 prefix 0, address 0", func(e *SecIPList) { e.PrefixLen = 0; clear(e.Addr[12:]) }},
		{"v6 prefix 0, address 0", func(e *SecIPList) { *e = b; e.PrefixLen = 0; e.Addr = [16]byte{} }},
		{"v4 prefix 33", func(e *SecIPList) { e.PrefixLen = 33 }},
		{"v6 prefix 129", func(e *SecIPList) { *e = b; e.PrefixLen = 129 }},
		{"v4 host bits", func(e *SecIPList) { e.PrefixLen = 24 }},
		{"v6 host bits", func(e *SecIPList) { *e = b; e.Addr[15] = 1 }},
	} {
		bad = a
		c.edit(&bad)
		if _, err := EncodeSecIPLists([]SecIPList{bad}); err == nil {
			t.Errorf("%s accepted", c.name)
		}
	}
	if _, err := EncodeSecIPLists(make([]SecIPList, IPListMaxEntries+1)); err == nil {
		t.Error("too many accepted")
	}
}

func TestBuildSecSnapIPLists(t *testing.T) {
	p := DefaultSecParams()
	data, err := BuildSecSnap(p, 1, "t", 0)
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(data, func(m uint16) bool { return m == SecFormatMajor })
	if err != nil || f.Header.FormatMajor != SecFormatMajor || f.Header.FormatMinor != SecFormatMinor {
		t.Fatal(err)
	}
	if _, _, err := f.ReadSection(SecSectionIPLists); err == nil {
		t.Fatal("empty lists wrote IP_LISTS")
	}
	a, _ := NewSecIPListAddr(netip.MustParseAddr("10.0.0.1"), IPListBlack, 0)
	p.IPLists = []SecIPList{a, a}
	if data, err = BuildSecSnap(p, 2, "t", 0); err != nil {
		t.Fatal(err)
	}
	if f, err = Parse(data, func(m uint16) bool { return m == SecFormatMajor }); err != nil {
		t.Fatal(err)
	}
	_, s, err := f.ReadSection(SecSectionIPLists)
	if err != nil || s.Flags&SectionRequired != 0 || s.Stride != SizeSecIPList || s.Count != 2 {
		t.Fatalf("section %+v", s)
	}
}

func TestIPListLookup(t *testing.T) {
	mk := func(pfx string, kind uint8, until uint64) SecIPList {
		p := netip.MustParsePrefix(pfx)
		e, err := NewSecIPList(p.Addr(), uint8(p.Bits()), kind, until)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	l := []SecIPList{
		mk("10.0.0.1/32", IPListBlack, 0),
		mk("10.0.0.1/32", IPListWhite, 0),
		mk("10.0.0.2/32", IPListManualBan, 100),
		mk("10.0.0.2/32", IPListManualBan, 300),
		mk("2001:db8::1/128", IPListWhite, 0),
		mk("10.8.0.0/16", IPListBlack, 0),
		mk("10.7.0.0/16", IPListManualBan, 500),
		mk("10.7.7.0/24", IPListManualBan, 400),
		mk("10.7.7.7/32", IPListWhite, 0),
		mk("2001:db9::/32", IPListBlack, 0),
		mk("128.0.0.0/1", IPListWhite, 0),
		// crossing lists (5.0, plan 23): the longest prefix is in effect
		mk("100.64.0.0/24", IPListBlack, 0),
		mk("100.64.0.10/32", IPListWhite, 0),
		mk("100.65.0.0/24", IPListWhite, 0),
		mk("100.65.0.1/32", IPListBlack, 0),
		mk("10.9.9.0/24", IPListBlack, 0),
		mk("10.9.9.9/32", IPListManualBan, 50),
	}
	unknown := mk("10.0.0.3/32", IPListBlack, 0)
	unknown.Kind = 9
	l = append(l, unknown)
	for _, c := range []struct {
		ip    string
		now   uint64
		hits  uint8
		eff   uint8
		until uint64
	}{
		{"10.0.0.1", 0, IPListHitBlack | IPListHitWhite, IPListEffBlack, 0},
		{"::ffff:10.0.0.1", 0, IPListHitBlack | IPListHitWhite, IPListEffBlack, 0},
		{"10.0.0.2", 299, IPListHitBanned, IPListEffBanned, 300},
		{"10.0.0.2", 300, 0, 0, 300},
		{"2001:db8::1", 0, IPListHitWhite, IPListEffWhite, 0},
		{"2001:db8::2", 0, 0, 0, 0},
		{"10.0.0.3", 0, 0, 0, 0},
		{"10.8.255.255", 0, IPListHitBlack, IPListEffBlack, 0},
		{"10.9.0.0", 0, 0, 0, 0},
		{"10.7.1.1", 499, IPListHitBanned, IPListEffBanned, 500},
		{"10.7.7.7", 499, IPListHitBanned | IPListHitWhite, IPListEffWhite, 500},
		{"10.7.7.7", 500, IPListHitWhite, IPListEffWhite, 500},
		// the /24 ban has ended, the /16 ban still runs (at now 450)
		{"10.7.7.1", 450, IPListHitBanned, IPListEffBanned, 500},
		{"10.7.7.1", 500, 0, 0, 500},
		{"2001:db9:1::", 0, IPListHitBlack, IPListEffBlack, 0},
		{"200.0.0.1", 0, IPListHitWhite, IPListEffWhite, 0},
		{"127.0.0.1", 0, 0, 0, 0},
		// a black /24 with a white /32 inside: white at .10 only
		{"100.64.0.10", 0, IPListHitBlack | IPListHitWhite, IPListEffWhite, 0},
		{"100.64.0.11", 0, IPListHitBlack, IPListEffBlack, 0},
		{"100.64.0.0", 0, IPListHitBlack, IPListEffBlack, 0},
		{"100.64.1.1", 0, 0, 0, 0},
		// a white /24 with a black /32 inside: black at .1 only
		{"100.65.0.1", 0, IPListHitBlack | IPListHitWhite, IPListEffBlack, 0},
		{"100.65.0.2", 0, IPListHitWhite, IPListEffWhite, 0},
		// an ended manual ban at the longest prefix: the black /24 decides
		{"10.9.9.9", 49, IPListHitBlack | IPListHitBanned, IPListEffBanned, 50},
		{"10.9.9.9", 50, IPListHitBlack, IPListEffBlack, 50},
	} {
		h, e, u := IPListLookupEff(l, netip.MustParseAddr(c.ip), c.now)
		if h != c.hits || e != c.eff || u != c.until {
			t.Errorf("%s at %d: %d/%d/%d, want %d/%d/%d", c.ip, c.now, h, e, u, c.hits, c.eff, c.until)
		}
		if h, u := IPListLookup(l, netip.MustParseAddr(c.ip), c.now); h != c.hits || u != c.until {
			t.Errorf("lookup: %s at %d: %d/%d, want %d/%d", c.ip, c.now, h, u, c.hits, c.until)
		}
		ix := NewIPListIndex(l)
		h, e, u = ix.LookupEff(netip.MustParseAddr(c.ip), c.now)
		if h != c.hits || e != c.eff || u != c.until {
			t.Errorf("index: %s at %d: %d/%d/%d, want %d/%d/%d", c.ip, c.now, h, e, u, c.hits, c.eff, c.until)
		}
		if h, u := ix.Lookup(netip.MustParseAddr(c.ip), c.now); h != c.hits || u != c.until {
			t.Errorf("index lookup: %s at %d: %d/%d, want %d/%d", c.ip, c.now, h, u, c.hits, c.until)
		}
	}
	if h, e, _ := IPListLookupEff(l, netip.Addr{}, 0); h != 0 || e != 0 {
		t.Error("invalid address hit")
	}
	if h, e, _ := NewIPListIndex(l).LookupEff(netip.Addr{}, 0); h != 0 || e != 0 {
		t.Error("invalid address hit (index)")
	}
}

func TestEncodeUnlockArgs(t *testing.T) {
	b, err := EncodeUnlockArgs(netip.MustParsePrefix("10.1.2.0/24"), true, true)
	if err != nil || len(b) != CmdIPArgsSize || b[0] != 4 || b[1] != 24 || b[2] != 3 ||
		!bytes.Equal(b[4:20], netip.MustParseAddr("::ffff:10.1.2.0").AsSlice()) ||
		binary.LittleEndian.Uint32(b[20:]) != 0 {
		t.Fatalf("%x %v", b, err)
	}
	for _, c := range []struct {
		clear, cascade bool
		flags          uint8
	}{{false, false, 0}, {true, false, CmdUnlockClearViolations}, {false, true, CmdUnlockCascade}, {true, true, 3}} {
		b, _ := EncodeUnlockArgs(netip.MustParsePrefix("10.1.2.3/32"), c.clear, c.cascade)
		if b[2] != c.flags {
			t.Errorf("%v %v: flags %d", c.clear, c.cascade, b[2])
		}
	}
	// masked; reserved bytes 0; mapped prefix taken as IPv4; IPv6
	b, _ = EncodeUnlockArgs(netip.MustParsePrefix("10.1.2.3/16"), false, false)
	if b[1] != 16 || b[16] != 10 || b[17] != 1 || b[18] != 0 || b[19] != 0 || b[3] != 0 || binary.LittleEndian.Uint32(b[20:]) != 0 {
		t.Fatalf("masked %x", b)
	}
	b, _ = EncodeUnlockArgs(netip.MustParsePrefix("::ffff:10.1.2.3/128"), false, false)
	if b[0] != 4 || b[1] != 32 {
		t.Fatalf("mapped %x", b)
	}
	b, _ = EncodeUnlockArgs(netip.MustParsePrefix("2001:db8::1/128"), false, false)
	if b[0] != 6 || b[1] != 128 || b[4] != 0x20 || b[19] != 1 {
		t.Fatalf("v6 %x", b)
	}
	for _, p := range []string{"0.0.0.0/0", "::ffff:0.0.0.0/90"} {
		if _, err := EncodeUnlockArgs(netip.MustParsePrefix(p), false, false); err == nil {
			t.Errorf("%s accepted", p)
		}
	}
	if _, err := EncodeUnlockArgs(netip.Prefix{}, false, false); err == nil {
		t.Error("invalid prefix accepted")
	}
}
