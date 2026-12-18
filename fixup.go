package format

import "encoding/binary"

// FixHeaderCRC recomputes header_crc32c in place. For tools and tests that
// deliberately build malformed files; normal writers use Builder.
func FixHeaderCRC(b []byte) {
	if len(b) < HeaderSize {
		return
	}
	binary.LittleEndian.PutUint32(b[252:], crc32c(b[:252]))
}

// FixBodyCRC recomputes body_crc32c in place (the header CRC must be fixed
// afterwards, since body_crc32c is inside the header).
func FixBodyCRC(b []byte) {
	if len(b) < HeaderSize {
		return
	}
	binary.LittleEndian.PutUint32(b[52:], crc32c(b[HeaderSize:]))
}
