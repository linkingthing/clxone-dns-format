package format

import "hash/crc32"

// castagnoli is the CRC32C table (Castagnoli polynomial), the one every
// clxone data-plane file uses (next/schema/00_common.md section 4).
var castagnoli = crc32.MakeTable(crc32.Castagnoli)

func crc32c(b []byte) uint32 {
	return crc32.Checksum(b, castagnoli)
}
