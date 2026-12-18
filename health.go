package format

import (
	"bytes"
	"encoding/binary"
)

// health.tbl (next/schema/02_health_table.md). The agent is the only
// writer: it creates the file with BuildHealthTable and then updates slots
// in place through a HealthWriter, under the per-slot seqlock of 6.1.

const (
	HTSectionInfo        uint32 = 1
	HTSectionMemberSlots uint32 = 2
	HTSectionPoolSlots   uint32 = 3
)

const (
	SizeHTInfo       = 32
	SizeHTMemberSlot = 64
	SizeHTPoolSlot   = 32

	HTFlagInUse uint32 = 1 << 0
	HTNoRTT     uint32 = 0xFFFFFFFF
	HTNoLoad    uint16 = 0xFFFF

	HTReachUnknown uint8 = 0
	HTReachUp      uint8 = 1
	HTReachDown    uint8 = 2

	HTPoolUnknown uint8 = 0
	HTPoolUp      uint8 = 1
	HTPoolDown    uint8 = 2
	HTPoolLocked  uint8 = 3
)

type HTInfo struct {
	LayoutGen       uint64
	MemberSlotCount uint32
	PoolSlotCount   uint32
	ReadRetryMax    uint32
	_               uint32
	_               uint64
}

// HTMemberSlot mirrors struct ht_member_slot.
type HTMemberSlot struct {
	Seq              uint32
	Flags            uint32
	DomainID         uint32
	PoolID           uint32
	TargetKind       uint8
	Reach            uint8
	_                uint16
	TargetID         uint32
	ValidUntilMs     uint64
	RTTUs            uint32
	BizLoad          uint16
	LinkLoad         uint16
	LoadValidUntilMs uint64
	HealthVersion    uint64
	LoadVersion      uint64
}

// HTPoolSlot mirrors struct ht_pool_slot.
type HTPoolSlot struct {
	Seq      uint32
	Flags    uint32
	DomainID uint32
	PoolID   uint32
	Status   uint8
	_        [7]uint8
	Version  uint64
}

// BuildHealthTable creates a health table image. members and pools give the
// initial content of each slot (a nil entry is a free slot); their lengths
// are the capacities. Seq is written as 0 regardless of the input.
func BuildHealthTable(members []*HTMemberSlot, pools []*HTPoolSlot, layoutGen, version uint64, producer string) ([]byte, error) {
	var mb, pb, ib bytes.Buffer
	for _, m := range members {
		var s HTMemberSlot
		if m != nil {
			s = *m
		}
		s.Seq = 0
		binary.Write(&mb, binary.LittleEndian, &s)
	}
	for _, p := range pools {
		var s HTPoolSlot
		if p != nil {
			s = *p
		}
		s.Seq = 0
		binary.Write(&pb, binary.LittleEndian, &s)
	}
	binary.Write(&ib, binary.LittleEndian, &HTInfo{LayoutGen: layoutGen, MemberSlotCount: uint32(len(members)),
		PoolSlotCount: uint32(len(pools)), ReadRetryMax: 4})
	b := New(FileHealthTable, 1, 0, version, producer)
	b.AddScalar(HTSectionInfo, ib.Bytes())
	b.AddSection(HTSectionMemberSlots, SectionRequired, SizeHTMemberSlot, uint32(len(members)), mb.Bytes())
	b.AddSection(HTSectionPoolSlots, SectionRequired, SizeHTPoolSlot, uint32(len(pools)), pb.Bytes())
	return b.Build()
}
