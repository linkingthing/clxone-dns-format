//go:build unix

package format

import (
	"encoding/binary"
	"fmt"
	"os"
	"sync/atomic"
)

// glsbStat reads one GLSB_STATS row (04 7.1). The key is written under the
// row's seqlock when the row is made; the counters are added to atomically
// without it (only the clear command writes them under the seqlock), so they
// are loaded atomically one by one: each is current, the set is not a
// snapshot, the same as COUNTERS.
func (s *StateFile) glsbStat(off uint64) (STGlsbStat, error) {
	seq := s.u32(off)
	le := binary.LittleEndian
	for i := 0; i <= s.ReadRetry; i++ {
		s1 := atomic.LoadUint32(seq)
		if s1&1 != 0 {
			continue
		}
		var v STGlsbStat
		v.Seq = s1
		v.Flags = atomic.LoadUint32(s.u32(off + 4))
		b := s.mem[off+8 : off+24]
		v.DomainID, v.PoolID, v.TargetKind, v.TargetID = le.Uint32(b[0:]), le.Uint32(b[4:]), b[8], le.Uint32(b[12:])
		c := []*uint64{&v.Selected, &v.SelectedDegraded, &v.CacheHits, &v.SchedFailNodata, &v.FallbackUsed,
			&v.LocalResolve, &v.Dropped, &v.FailRcodeRewritten}
		for k, p := range c {
			*p = atomic.LoadUint64(s.u64(off + 24 + uint64(k)*8))
		}
		if atomic.LoadUint32(seq) == s1 {
			return v, nil
		}
	}
	return STGlsbStat{}, ErrBusy
}

// EachGlsbStat calls fn for every in-use GLSB_STATS row; rows that cannot
// be read consistently are skipped and counted in the return value.
func (s *StateFile) EachGlsbStat(fn func(slot uint32, g *STGlsbStat)) (skipped int) {
	sec := s.sections[STSectionGlsbStats]
	for i := uint32(0); i < sec.Count; i++ {
		g, err := s.glsbStat(sec.Off + uint64(i)*uint64(sec.Stride))
		if err != nil {
			skipped++
			continue
		}
		if g.Flags&STFlagInUse != 0 {
			fn(i, &g)
		}
	}
	return skipped
}

// GlsbNames are the names of a glsb.snap by stable id, for labelling
// statistics: domains and pools by name, services by name, records by
// their value text.
type GlsbNames struct {
	Version  uint64
	Domains  map[uint32]string
	Pools    map[uint32]string
	Services map[uint32]string
	Records  map[uint32]string
}

// ReadGlsbNames loads and validates a glsb.snap (format major GlsbFormatMajor) and
// returns its names.
func ReadGlsbNames(path string) (*GlsbNames, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseGlsbNames(data)
}

// ParseGlsbNames is ReadGlsbNames on a file image.
func ParseGlsbNames(data []byte) (*GlsbNames, error) {
	f, err := Parse(data, func(m uint16) bool { return m == GlsbFormatMajor })
	if err != nil {
		return nil, err
	}
	if f.Header.FileType != FileGlsbSnapshot {
		return nil, fmt.Errorf("%w: %s", ErrFileType, f.Header.FileType)
	}
	strs, _, err := f.ReadSection(GlsbSectionStrings)
	if err != nil {
		return nil, err
	}
	str := func(s Str) (string, error) {
		if uint64(s.Off)+uint64(s.Len) > uint64(len(strs)) {
			return "", fmt.Errorf("glsb.snap: string %d+%d outside STRINGS (%d)", s.Off, s.Len, len(strs))
		}
		return string(strs[s.Off : s.Off+s.Len]), nil
	}
	n := &GlsbNames{Version: f.Header.ContentVersion, Domains: map[uint32]string{}, Pools: map[uint32]string{},
		Services: map[uint32]string{}, Records: map[uint32]string{}}
	var (
		d GlsbDomainRec
		p GlsbPoolRec
		sv GlsbServiceRec
		r GlsbRecordRec
	)
	for _, t := range []struct {
		id  uint32
		rec any
		key func() (uint32, Str)
		out map[uint32]string
	}{
		{GlsbSectionDomains, &d, func() (uint32, Str) { return d.StableID, d.NameText }, n.Domains},
		{GlsbSectionPools, &p, func() (uint32, Str) { return p.StableID, p.NameText }, n.Pools},
		{GlsbSectionServices, &sv, func() (uint32, Str) { return sv.StableID, sv.NameText }, n.Services},
		{GlsbSectionRecords, &r, func() (uint32, Str) { return r.StableID, r.Text }, n.Records},
	} {
		b, sec, err := f.ReadSection(t.id)
		if err != nil {
			return nil, err
		}
		size := binary.Size(t.rec)
		if sec.Count > 0 && int(sec.Stride) < size {
			return nil, fmt.Errorf("glsb.snap: section %d stride %d < %d", t.id, sec.Stride, size)
		}
		for i := uint32(0); i < sec.Count; i++ {
			off := uint64(i) * uint64(sec.Stride)
			if _, err := binary.Decode(b[off:off+uint64(size)], binary.LittleEndian, t.rec); err != nil {
				return nil, err
			}
			id, text := t.key()
			s, err := str(text)
			if err != nil {
				return nil, err
			}
			t.out[id] = s
		}
	}
	return n, nil
}
