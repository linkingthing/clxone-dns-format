package format

import "testing"

// TestTrustEcsOnlyFieldLayout: sec.snap 5.2 / glsb.snap 4.1 carry
// TrustEcsOnly at offset 49 (schema/05_sec.md 3.5, schema/01 3; user 12-07).
func TestTrustEcsOnlyFieldLayout(t *testing.T) {
	sg := SecGlobal{PreferEcs: 1, TrustEcsOnly: 1}
	b := encodeSecGlobal(&sg)
	if len(b) != SizeSecGlobal {
		t.Fatalf("sec global size %d, want %d", len(b), SizeSecGlobal)
	}
	if b[48] != 1 || b[49] != 1 {
		t.Errorf("sec global prefer/trust bytes %d %d, want 1 1", b[48], b[49])
	}
	if SecFormatMajor != 5 || SecFormatMinor != 3 {
		t.Errorf("sec version %d.%d, want 5.3", SecFormatMajor, SecFormatMinor)
	}

	if (GlsbGlobalRec{TrustEcsOnly: 1}).TrustEcsOnly != 1 {
		t.Error("glsb global record drops TrustEcsOnly")
	}
	if b2u(true) != 1 {
		t.Error("b2u")
	}
	if GlsbFormatMajor != 4 || GlsbFormatMinor != 2 {
		t.Errorf("glsb version %d.%d, want 4.2", GlsbFormatMajor, GlsbFormatMinor)
	}
	g := GlsbGlobal{PreferEcs: true, TrustEcsOnly: true}
	if !g.TrustEcsOnly || !g.PreferEcs {
		t.Error("glsb global fields not set")
	}
}
