package format

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func pinClock(t *testing.T) {
	old := nowMs
	nowMs = func() uint64 { return 1763000000000 }
	t.Cleanup(func() { nowMs = old })
}

func sample(t *testing.T) []byte {
	t.Helper()
	pinClock(t)
	b := New(FileSecParams, 1, 0, 42, "clxone-format-test").
		Dep(FileGeo, 7).
		AddScalar(SecSectionGlobal, bytes.Repeat([]byte{0xAB}, 64)).
		AddSection(SecSectionExemptNets, SectionRequired, 24, 3, bytes.Repeat([]byte{1}, 72)).
		AddSection(SecSectionCapacity, SectionRequired, 0, 0, make([]byte, 48)).
		AddSection(100, 0, 0, 0, nil) // empty optional section
	data, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestRoundTrip(t *testing.T) {
	data := sample(t)
	f, err := Parse(data, func(m uint16) bool { return m == 1 })
	if err != nil {
		t.Fatal(err)
	}
	h := f.Header
	if h.FileType != FileSecParams || h.ContentVersion != 42 || h.Producer != "clxone-format-test" {
		t.Fatalf("header: %+v", h)
	}
	if len(h.Deps) != 1 || h.Deps[0] != (Dep{FileType: uint16(FileGeo), ContentVersion: 7}) {
		t.Fatalf("deps: %+v", h.Deps)
	}
	g, s, err := f.ReadSection(SecSectionGlobal)
	if err != nil || len(g) != 64 || g[0] != 0xAB || s.Off%64 != 0 {
		t.Fatalf("global section: %v len=%d off=%d", err, len(g), s.Off)
	}
	_, s, err = f.ReadSection(SecSectionExemptNets)
	if err != nil || s.Stride != 24 || s.Count != 3 {
		t.Fatalf("exempt section: %v %+v", err, s)
	}
	if _, _, err := f.ReadSection(99); !errors.Is(err, ErrNoSection) {
		t.Fatalf("missing section: %v", err)
	}
}

func TestCorruptionRejected(t *testing.T) {
	data := sample(t)
	accept := func(m uint16) bool { return m == 1 }
	cases := []struct {
		name   string
		mutate func([]byte) []byte
		want   error
	}{
		{"magic", func(b []byte) []byte { b[0] ^= 1; return b }, ErrMagic},
		{"endian", func(b []byte) []byte { b[4] ^= 1; return b }, ErrEndian},
		{"header byte", func(b []byte) []byte { b[20] ^= 1; return b }, ErrHeaderCRC},
		{"body byte", func(b []byte) []byte { b[len(b)-1] ^= 1; return b }, ErrBodyCRC},
		{"truncated", func(b []byte) []byte { return b[:len(b)-64] }, ErrFileSize},
		{"short", func(b []byte) []byte { return b[:100] }, ErrShortHeader},
	}
	for _, c := range cases {
		img := c.mutate(append([]byte(nil), data...))
		if _, err := Parse(img, accept); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
	if _, err := Parse(data, func(m uint16) bool { return m == 2 }); !errors.Is(err, ErrFormatMajor) {
		t.Errorf("major: got %v", err)
	}
}

func TestBuilderRejectsBadSections(t *testing.T) {
	if _, err := New(FileSecParams, 1, 0, 1, "x").AddScalar(0, nil).Build(); err == nil {
		t.Error("id 0 accepted")
	}
	if _, err := New(FileSecParams, 1, 0, 1, "x").AddScalar(1, nil).AddScalar(1, nil).Build(); err == nil {
		t.Error("duplicate id accepted")
	}
	if _, err := New(FileSecParams, 1, 0, 1, "x").AddSection(1, 0, 8, 2, make([]byte, 8)).Build(); err == nil {
		t.Error("stride*count > len accepted")
	}
}

func TestPublish(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sec.snap")
	if err := Publish(path, sample(t), 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, func(m uint16) bool { return m == 1 }); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("temp file left behind: %v", ents)
	}
}

func TestCRC32CKnownValue(t *testing.T) {
	// RFC 3720 B.4: CRC32C of 32 zero bytes is 0x8A9136AA.
	if got := crc32c(make([]byte, 32)); got != 0x8A9136AA {
		t.Fatalf("crc32c = %#x", got)
	}
}

// P1-2: Builder fill sections are written directly into the file buffer; the
// size comes from the declared size, not from a data slice.
func TestBuilderFillSection(t *testing.T) {
	data, err := New(FileSecParams, 1, 0, 1, "x").
		Dep(FileGeo, 2).
		AddScalar(SecSectionGlobal, make([]byte, 64)).
		AddSectionFill(SecSectionExemptNets, SectionRequired, 24, 2, 48, func(d []byte) error {
			copy(d, []byte("filled"))
			return nil
		}).Build()
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(data, func(m uint16) bool { return m == 1 })
	if err != nil {
		t.Fatal(err)
	}
	sec, meta, err := f.ReadSection(SecSectionExemptNets)
	if err != nil || meta.Size != 48 || meta.Stride != 24 || meta.Count != 2 ||
		string(sec[:6]) != "filled" || sec[6] != 0 {
		t.Fatalf("fill section: %v %+v %q", err, meta, sec[:8])
	}
	if _, err := New(FileSecParams, 1, 0, 1, "x").
		AddSectionFill(1, 0, 8, 2, 8, func([]byte) error { return nil }).Build(); err == nil {
		t.Error("fill stride*count > size accepted")
	}
	if _, err := New(FileSecParams, 1, 0, 1, "x").
		AddSectionFill(1, 0, 0, 0, 8, func([]byte) error { return errors.New("fill failed") }).Build(); err == nil ||
		err.Error() != "fill failed" {
		t.Errorf("fill error: %v", err)
	}
}
