// Package format implements the on-disk files shared by the clxone DNS
// data-plane agent and the named plugin: the 256-byte file header, the
// section table, CRC32C and atomic publish. The authority for the layout is
// next/schema/00_common.md and the C header include/clxg_format.h; this
// package must agree with both byte for byte (tests/cross.sh checks it).
package format

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	// Magic is the bytes 'C' 'L' 'X' 'G' read little-endian.
	Magic      uint32 = 0x47584C43
	EndianMark uint32 = 0x01020304

	HeaderSize   = 256
	SectionSize  = 32
	SectionAlign = 64
	MaxSections  = 64
	MaxDeps      = 4
	ProducerLen  = 32
)

// FileType numbers, fixed in next/schema/00_common.md section 4.
type FileType uint16

const (
	FileGlsbSnapshot FileType = 1
	FileSecParams    FileType = 2
	FileDomainLib    FileType = 3
	FileGeo          FileType = 4
	FileHealthTable  FileType = 5
	FileState        FileType = 6
)

var fileNameByType = map[FileType]string{
	FileGlsbSnapshot: "glsb.snap",
	FileSecParams:    "sec.snap",
	FileDomainLib:    "domainlib.snap",
	FileGeo:          "geo.snap",
	FileHealthTable:  "health.tbl",
	FileState:        "state.dat",
}

func (t FileType) String() string {
	if s, ok := fileNameByType[t]; ok {
		return s
	}
	return fmt.Sprintf("file-type-%d", uint16(t))
}

// TypeForName returns the file type of a base name, if known.
func TypeForName(name string) (FileType, bool) {
	for t, s := range fileNameByType {
		if s == name {
			return t, true
		}
	}
	return 0, false
}

// IsReadOnly reports whether the file type is one of the four snapshots, i.e.
// published by rename and never modified in place.
func (t FileType) IsReadOnly() bool {
	return t >= FileGlsbSnapshot && t <= FileGeo
}

// Section flags.
const (
	SectionRequired uint32 = 1 << 0
)

// Dep is one entry of the header's dependency list.
type Dep struct {
	FileType       uint16
	ContentVersion uint64
}

// Header mirrors struct clxg_file_header.
type Header struct {
	FileType        FileType
	FormatMajor     uint16
	FormatMinor     uint16
	ContentVersion  uint64
	GeneratedAtMs   uint64
	FileSize        uint64
	SectionCount    uint32
	SectionTableOff uint32
	Flags           uint32
	BodyCRC32C      uint32
	Producer        string
	Deps            []Dep
	// HeaderCRC32C is filled in by Marshal and checked by Parse.
	HeaderCRC32C uint32
}

// FlagHasBodyCRC says body_crc32c is valid.
const FlagHasBodyCRC uint32 = 1 << 0

// Section mirrors struct clxg_section.
type Section struct {
	ID     uint32
	Flags  uint32
	Off    uint64
	Size   uint64
	Stride uint32
	Count  uint32
}

// marshalHeader encodes h into a fresh 256-byte block and fills both CRCs.
func marshalHeader(h *Header, bodyCRC uint32) ([]byte, error) {
	if len(h.Producer) >= ProducerLen {
		return nil, fmt.Errorf("producer string too long (%d)", len(h.Producer))
	}
	if len(h.Deps) > MaxDeps {
		return nil, fmt.Errorf("too many deps (%d)", len(h.Deps))
	}
	b := make([]byte, HeaderSize)
	le := binary.LittleEndian
	le.PutUint32(b[0:], Magic)
	le.PutUint32(b[4:], EndianMark)
	le.PutUint16(b[8:], uint16(h.FileType))
	le.PutUint16(b[10:], HeaderSize)
	le.PutUint16(b[12:], h.FormatMajor)
	le.PutUint16(b[14:], h.FormatMinor)
	le.PutUint64(b[16:], h.ContentVersion)
	le.PutUint64(b[24:], h.GeneratedAtMs)
	le.PutUint64(b[32:], h.FileSize)
	le.PutUint32(b[40:], h.SectionCount)
	le.PutUint32(b[44:], h.SectionTableOff)
	le.PutUint32(b[48:], h.Flags)
	le.PutUint32(b[52:], bodyCRC)
	copy(b[56:56+ProducerLen], h.Producer)
	for i, d := range h.Deps {
		off := 88 + i*16
		le.PutUint16(b[off:], d.FileType)
		le.PutUint64(b[off+8:], d.ContentVersion)
	}
	le.PutUint32(b[252:], crc32c(b[:252]))
	return b, nil
}

// parseHeader decodes and checks a file header. The checks are the ones the
// reader must perform (next/schema/00_common.md section 4), except the
// file-type-vs-name and file-size checks which need the file itself.
func parseHeader(b []byte, want FileType, acceptMajor func(uint16) bool) (*Header, error) {
	if len(b) < HeaderSize {
		return nil, ErrShortHeader
	}
	le := binary.LittleEndian
	if le.Uint32(b[0:]) != Magic {
		return nil, ErrMagic
	}
	if le.Uint32(b[4:]) != EndianMark {
		return nil, ErrEndian
	}
	ft := FileType(le.Uint16(b[8:]))
	if want != 0 && ft != want {
		return nil, fmt.Errorf("%w: header says %s, expected %s", ErrFileType, ft, want)
	}
	if _, ok := fileNameByType[ft]; !ok {
		return nil, fmt.Errorf("%w: unknown type %d", ErrFileType, uint16(ft))
	}
	if le.Uint16(b[10:]) != HeaderSize {
		return nil, fmt.Errorf("%w: %d", ErrHeaderSize, le.Uint16(b[10:]))
	}
	major := le.Uint16(b[12:])
	if acceptMajor != nil && !acceptMajor(major) {
		return nil, fmt.Errorf("%w: %d", ErrFormatMajor, major)
	}
	if le.Uint32(b[252:]) != crc32c(b[:252]) {
		return nil, ErrHeaderCRC
	}
	h := &Header{
		FileType:        ft,
		FormatMajor:     major,
		FormatMinor:     le.Uint16(b[14:]),
		ContentVersion:  le.Uint64(b[16:]),
		GeneratedAtMs:   le.Uint64(b[24:]),
		FileSize:        le.Uint64(b[32:]),
		SectionCount:    le.Uint32(b[40:]),
		SectionTableOff: le.Uint32(b[44:]),
		Flags:           le.Uint32(b[48:]),
		BodyCRC32C:      le.Uint32(b[52:]),
		Producer:        string(b[56 : 56+ProducerLen]),
		HeaderCRC32C:    le.Uint32(b[252:]),
	}
	if i := indexByte(h.Producer, 0); i >= 0 {
		h.Producer = h.Producer[:i]
	}
	for i := 0; i < MaxDeps; i++ {
		off := 88 + i*16
		dt := le.Uint16(b[off:])
		if dt == 0 {
			continue
		}
		h.Deps = append(h.Deps, Dep{FileType: dt, ContentVersion: le.Uint64(b[off+8:])})
	}
	if h.SectionCount > MaxSections {
		return nil, fmt.Errorf("%w: %d sections", ErrSectionTable, h.SectionCount)
	}
	return h, nil
}

func indexByte(s string, c byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return i
		}
	}
	return -1
}

var (
	ErrShortHeader  = errors.New("file shorter than the header")
	ErrMagic        = errors.New("bad magic")
	ErrEndian       = errors.New("not little-endian (bad endian mark)")
	ErrFileType     = errors.New("unexpected file type")
	ErrHeaderSize   = errors.New("bad header size")
	ErrFormatMajor  = errors.New("unsupported format major version")
	ErrHeaderCRC    = errors.New("header CRC mismatch")
	ErrFileSize     = errors.New("file_size does not match the actual size")
	ErrSectionTable = errors.New("bad section table")
	ErrBodyCRC      = errors.New("body CRC mismatch")
	ErrNoSection    = errors.New("no such section")
)

// ParseSections decodes n section entries from b (which starts at the table).
func parseSections(b []byte, n uint32) ([]Section, error) {
	if uint64(len(b)) < uint64(n)*SectionSize {
		return nil, fmt.Errorf("%w: table truncated", ErrSectionTable)
	}
	le := binary.LittleEndian
	out := make([]Section, n)
	for i := range out {
		o := i * SectionSize
		out[i] = Section{
			ID:     le.Uint32(b[o:]),
			Flags:  le.Uint32(b[o+4:]),
			Off:    le.Uint64(b[o+8:]),
			Size:   le.Uint64(b[o+16:]),
			Stride: le.Uint32(b[o+24:]),
			Count:  le.Uint32(b[o+28:]),
		}
	}
	return out, nil
}

func marshalSection(s Section) []byte {
	b := make([]byte, SectionSize)
	le := binary.LittleEndian
	le.PutUint32(b[0:], s.ID)
	le.PutUint32(b[4:], s.Flags)
	le.PutUint64(b[8:], s.Off)
	le.PutUint64(b[16:], s.Size)
	le.PutUint32(b[24:], s.Stride)
	le.PutUint32(b[28:], s.Count)
	return b
}

// validateSections checks the rules of 00_common.md section 5 against the
// actual file size: sections inside the file, 64-byte aligned, no overlap,
// no duplicate id, stride*count <= size.
func validateSections(secs []Section, fileSize uint64) error {
	seen := make(map[uint32]struct{}, len(secs))
	for i, s := range secs {
		if s.ID == 0 {
			return fmt.Errorf("%w: section %d has id 0", ErrSectionTable, i)
		}
		if _, dup := seen[s.ID]; dup {
			return fmt.Errorf("%w: duplicate id %d", ErrSectionTable, s.ID)
		}
		seen[s.ID] = struct{}{}
		if s.Off%SectionAlign != 0 {
			return fmt.Errorf("%w: section %d offset %d not aligned", ErrSectionTable, s.ID, s.Off)
		}
		if s.Off < HeaderSize || s.Off > fileSize || s.Size > fileSize-s.Off {
			return fmt.Errorf("%w: section %d outside the file", ErrSectionTable, s.ID)
		}
		if uint64(s.Stride)*uint64(s.Count) > s.Size {
			return fmt.Errorf("%w: section %d stride*count > size", ErrSectionTable, s.ID)
		}
	}
	for i := range secs {
		for j := i + 1; j < len(secs); j++ {
			a, b := secs[i], secs[j]
			if a.Size == 0 || b.Size == 0 {
				continue // empty sections carry no bytes; overlap is harmless
			}
			if a.Off < b.Off+b.Size && b.Off < a.Off+a.Size {
				return fmt.Errorf("%w: sections %d and %d overlap", ErrSectionTable, a.ID, b.ID)
			}
		}
	}
	return nil
}

// align64 rounds up to the next multiple of 64.
func align64(n uint64) uint64 { return (n + SectionAlign - 1) &^ (SectionAlign - 1) }

// nowMs is a variable so tests can pin the timestamp.
var nowMs = func() uint64 { return uint64(time.Now().UnixMilli()) }

// Publish writes data to path atomically: tmp file, fsync, rename, fsync dir.
func Publish(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid())
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
