package format

import (
	"encoding/binary"
	"sync/atomic"
)

// rateStat reads one RATE_STATS row (05_sec.md 11.5). As GLSB_STATS: the
// key under the row's seqlock, the counters atomically one by one.
func (s *StateFile) rateStat(off uint64) (STRateStat, error) {
	seq := s.u32(off)
	for i := 0; i <= s.ReadRetry; i++ {
		s1 := atomic.LoadUint32(seq)
		if s1&1 != 0 {
			continue
		}
		var v STRateStat
		v.Seq = s1
		v.Flags = atomic.LoadUint32(s.u32(off + 4))
		v.RuleID = binary.LittleEndian.Uint32(s.mem[off+8:])
		for k, p := range []*uint64{&v.Matched, &v.Over, &v.Denied, &v.LastOverMs, &v.GoneMs} {
			*p = atomic.LoadUint64(s.u64(off + 16 + uint64(k)*8))
		}
		if atomic.LoadUint32(seq) == s1 {
			return v, nil
		}
	}
	return STRateStat{}, ErrBusy
}

// HasRateStats tells whether the file has RATE_STATS (format 1.1 files
// made by a plugin with rate limit rules).
func (s *StateFile) HasRateStats() bool {
	sec, ok := s.sections[STSectionRateStats]
	return ok && sec.Stride == SizeSTRateStat && sec.Count != 0
}

// EachRateStat calls fn for every in-use RATE_STATS row; rows that cannot
// be read consistently are skipped and counted.
func (s *StateFile) EachRateStat(fn func(slot uint32, r *STRateStat)) (skipped int) {
	if !s.HasRateStats() {
		return 0
	}
	sec := s.sections[STSectionRateStats]
	for i := uint32(0); i < sec.Count; i++ {
		r, err := s.rateStat(sec.Off + uint64(i)*uint64(sec.Stride))
		if err != nil {
			skipped++
			continue
		}
		if r.Flags&STFlagInUse != 0 {
			fn(i, &r)
		}
	}
	return skipped
}
