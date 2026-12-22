package format

import (
	"encoding/binary"
	"fmt"
	"os"
)

// Builder assembles a read-only file (snapshot, params, domain lib, geo) or a
// freshly created writable file (health table, state file) in memory.
//
// Usage: New(FileType...), AddSection for each section, then Build.
// Sections may be added in any order; the builder lays them out 64-byte
// aligned after the header and the section table, in the order they were
// added, so callers never compute offsets themselves.
type Builder struct {
	ft       FileType
	major    uint16
	minor    uint16
	version  uint64
	producer string
	deps     []Dep
	sections []builderSection
	bodyCRC  bool
}

type builderSection struct {
	id     uint32
	flags  uint32
	data   []byte
	size   int
	fill   func([]byte) error
	stride uint32
	count  uint32
}

func (s *builderSection) sizeBytes() int {
	if s.fill != nil {
		return s.size
	}
	return len(s.data)
}

// New starts a builder. major/minor are the format version to write; version
// is the content_version (monotonic, assigned by the agent).
func New(ft FileType, major, minor uint16, version uint64, producer string) *Builder {
	return &Builder{
		ft:       ft,
		major:    major,
		minor:    minor,
		version:  version,
		producer: producer,
		bodyCRC:  ft.IsReadOnly(),
	}
}

// Dep records a dependency on another file's version.
func (b *Builder) Dep(ft FileType, version uint64) *Builder {
	b.deps = append(b.deps, Dep{FileType: uint16(ft), ContentVersion: version})
	return b
}

// AddSection appends a section. stride and count describe the element layout
// (0,0 for scalar sections). The slice is retained, not copied: Build copies
// it into the file, so the caller must not modify data until Build returns.
func (b *Builder) AddSection(id uint32, flags uint32, stride, count uint32, data []byte) *Builder {
	b.sections = append(b.sections, builderSection{
		id: id, flags: flags, stride: stride, count: count, data: data,
	})
	return b
}

// AddSectionFill appends a section of size bytes whose content is written
// into the file during Build by fill; the section is never held as a
// separate copy. fill receives exactly size bytes, zeroed by Build.
func (b *Builder) AddSectionFill(id uint32, flags uint32, stride, count uint32, size int, fill func([]byte) error) *Builder {
	b.sections = append(b.sections, builderSection{
		id: id, flags: flags, fill: fill, size: size, stride: stride, count: count,
	})
	return b
}

// AddScalar is AddSection for a non-array section.
func (b *Builder) AddScalar(id uint32, data []byte) *Builder {
	return b.AddSection(id, SectionRequired, 0, 0, data)
}

// SectionCount returns how many sections have been added.
func (b *Builder) SectionCount() int { return len(b.sections) }

// Build lays out and encodes the whole file.
func (b *Builder) Build() ([]byte, error) {
	if len(b.sections) > MaxSections {
		return nil, fmt.Errorf("too many sections (%d)", len(b.sections))
	}
	ids := make(map[uint32]struct{}, len(b.sections))
	for _, s := range b.sections {
		if s.id == 0 {
			return nil, fmt.Errorf("section id 0 is reserved")
		}
		if _, dup := ids[s.id]; dup {
			return nil, fmt.Errorf("duplicate section id %d", s.id)
		}
		ids[s.id] = struct{}{}
		if s.sizeBytes() < 0 || uint64(s.stride)*uint64(s.count) > uint64(s.sizeBytes()) {
			return nil, fmt.Errorf("section %d: stride*count > data length", s.id)
		}
	}

	tableOff := align64(HeaderSize)
	dataStart := align64(uint64(tableOff) + uint64(len(b.sections))*SectionSize)

	offs := make([]uint64, len(b.sections))
	total := dataStart
	for i, s := range b.sections {
		offs[i] = total
		total = align64(total + uint64(s.sizeBytes()))
	}

	out := make([]byte, total)
	for i, s := range b.sections {
		if s.fill != nil {
			if err := s.fill(out[offs[i] : offs[i]+uint64(s.size)]); err != nil {
				return nil, err
			}
			continue
		}
		copy(out[offs[i]:], s.data)
	}

	// Section table.
	for i, s := range b.sections {
		sec := Section{ID: s.id, Flags: s.flags, Off: offs[i], Size: uint64(s.sizeBytes()), Stride: s.stride, Count: s.count}
		copy(out[uint64(tableOff)+uint64(i)*SectionSize:], marshalSection(sec))
	}

	var bodyCRC uint32
	var flags uint32
	if b.bodyCRC {
		bodyCRC = crc32c(out[HeaderSize:])
		flags = FlagHasBodyCRC
	}
	h := &Header{
		FileType:        b.ft,
		FormatMajor:     b.major,
		FormatMinor:     b.minor,
		ContentVersion:  b.version,
		GeneratedAtMs:   nowMs(),
		FileSize:        total,
		SectionCount:    uint32(len(b.sections)),
		SectionTableOff: uint32(tableOff),
		Flags:           flags,
		Producer:        b.producer,
		Deps:            b.deps,
	}
	hb, err := marshalHeader(h, bodyCRC)
	if err != nil {
		return nil, err
	}
	copy(out, hb)
	return out, nil
}

// BuildAndPublish builds the file and publishes it atomically at path.
func (b *Builder) BuildAndPublish(path string) (*Header, error) {
	data, err := b.Build()
	if err != nil {
		return nil, err
	}
	if err := Publish(path, data, 0640); err != nil {
		return nil, err
	}
	h, err := parseHeader(data, b.ft, nil)
	return h, err
}

// Section IDs: keep a registry here so the plugin and the agent cannot drift.
// Each file's own document assigns the numbers; these constants mirror them.
const (
	// sec.snap (next/schema/05_sec.md section 2)
	SecSectionGlobal      uint32 = 1
	SecSectionCapacity    uint32 = 2
	SecSectionDDoS        uint32 = 3
	SecSectionTunnel      uint32 = 4
	SecSectionDomainGuard uint32 = 5
	SecSectionFailRcode   uint32 = 6
	SecSectionGray        uint32 = 7
	SecSectionCacheProt   uint32 = 8
	SecSectionExemptNets  uint32 = 9
	// ECS_SOURCES (4.1, 11-30): optional, the trusted sources of an ECS
	// option (05_sec.md 3.5).
	SecSectionEcsSources uint32 = 19
)

// ReadSection returns the raw bytes of section id from a loaded file. The
// returned slice aliases the loaded image (and the mmap of a mapped file):
// callers must treat it as read-only and copy it to keep it.
func (f *File) ReadSection(id uint32) ([]byte, Section, error) {
	for _, s := range f.Sections {
		if s.ID == id {
			end := s.Off + s.Size
			if end > uint64(len(f.data)) {
				return nil, s, fmt.Errorf("%w: section %d past end", ErrSectionTable, id)
			}
			return f.data[s.Off:end], s, nil
		}
	}
	return nil, Section{}, fmt.Errorf("%w: %d", ErrNoSection, id)
}

// File is a validated, parsed file still held in memory.
type File struct {
	Header   *Header
	Sections []Section
	data     []byte
}

// Load reads and fully validates a file from disk.
func Load(path string, acceptMajor func(uint16) bool) (*File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data, acceptMajor)
}

// Parse validates a file image and returns its sections. All reader-side
// checks from next/schema/00_common.md sections 4 and 5 are applied here.
func Parse(data []byte, acceptMajor func(uint16) bool) (*File, error) {
	h, err := parseHeader(data, 0, acceptMajor)
	if err != nil {
		return nil, err
	}
	if h.FileSize != uint64(len(data)) {
		return nil, fmt.Errorf("%w: header %d, actual %d", ErrFileSize, h.FileSize, len(data))
	}
	tableEnd := uint64(h.SectionTableOff) + uint64(h.SectionCount)*SectionSize
	if uint64(h.SectionTableOff) < HeaderSize || tableEnd > uint64(len(data)) {
		return nil, fmt.Errorf("%w: table outside the file", ErrSectionTable)
	}
	secs, err := parseSections(data[h.SectionTableOff:], h.SectionCount)
	if err != nil {
		return nil, err
	}
	if err := validateSections(secs, uint64(len(data))); err != nil {
		return nil, err
	}
	if h.Flags&FlagHasBodyCRC != 0 || h.FileType.IsReadOnly() {
		if h.Flags&FlagHasBodyCRC == 0 {
			return nil, fmt.Errorf("%w: read-only file without body CRC", ErrBodyCRC)
		}
		if crc32c(data[HeaderSize:]) != h.BodyCRC32C {
			return nil, ErrBodyCRC
		}
	}
	return &File{Header: h, Sections: secs, data: data}, nil
}

// U16/U32/U64 read fixed-width little-endian values at offset off of the given
// section. They panic on out-of-range offsets; callers are expected to have
// checked the section length against the structure size once.
func U16(b []byte, off int) uint16 { return binary.LittleEndian.Uint16(b[off:]) }
func U32(b []byte, off int) uint32 { return binary.LittleEndian.Uint32(b[off:]) }
func U64(b []byte, off int) uint64 { return binary.LittleEndian.Uint64(b[off:]) }
