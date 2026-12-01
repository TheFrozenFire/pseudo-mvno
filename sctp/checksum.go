package sctp

import (
	"encoding/binary"
	"hash/crc32"
)

// crcTable is CRC-32C (Castagnoli), the polynomial SCTP uses.
// Go's hash/crc32 inverts the register on the way in and out, which is the
// init and xor-out of 0xffffffff used by CRC-32C.
var crcTable = crc32.MakeTable(crc32.Castagnoli)

// putChecksum writes the packet checksum at bytes 8..12.
//
// The field is stored little-endian. RFC 3309's sample compares the residue
// after ntohl, but Linux stores cpu_to_le32 of the CRC and that is the
// encoding on the wire. The checksum field is zero while the CRC is computed.
func putChecksum(pkt []byte) {
	if len(pkt) < commonHeaderLen {
		return
	}
	binary.LittleEndian.PutUint32(pkt[8:12], 0)
	binary.LittleEndian.PutUint32(pkt[8:12], crc32c(pkt))
}

func validChecksum(pkt []byte) bool {
	if len(pkt) < commonHeaderLen {
		return false
	}
	got := binary.LittleEndian.Uint32(pkt[8:12])
	return got == crc32c(pkt)
}

func crc32c(pkt []byte) uint32 {
	sum := crc32.Update(0, crcTable, pkt[:8])
	var zero [4]byte
	sum = crc32.Update(sum, crcTable, zero[:])
	if len(pkt) > commonHeaderLen {
		sum = crc32.Update(sum, crcTable, pkt[commonHeaderLen:])
	}
	return sum
}
