package sctp

import (
	"encoding/binary"
	"fmt"
)

const commonHeaderLen = 12

// Chunk types from RFC 9260.
const (
	chunkData             byte = 0
	chunkInit             byte = 1
	chunkInitAck          byte = 2
	chunkSack             byte = 3
	chunkHeartbeat        byte = 4
	chunkHeartbeatAck     byte = 5
	chunkAbort            byte = 6
	chunkShutdown         byte = 7
	chunkShutdownAck      byte = 8
	chunkError            byte = 9
	chunkCookieEcho       byte = 10
	chunkCookieAck        byte = 11
	chunkShutdownComplete byte = 14
)

// DATA flags. Bit 0 of the flags byte is E, bit 1 is B, bit 2 is U.
const (
	flagEnd   byte = 0x01
	flagBegin byte = 0x02
)

// The T bit on ABORT and SHUTDOWN-COMPLETE. Set when the sender has no
// transmission control block and copied the verification tag from the
// packet that provoked the chunk.
const flagT byte = 0x01

const (
	paramHeartbeat    uint16 = 1
	paramStateCookie  uint16 = 7
	causeStaleCookie  uint16 = 3
	causeInvalidParam uint16 = 7
)

const (
	dataHeaderLen = 16 // chunk header plus TSN, stream, SSN, PPID
)

type header struct {
	src uint16
	dst uint16
	tag uint32
}

type chunk struct {
	typ   byte
	flags byte
	value []byte
}

func buildPacket(src, dst uint16, tag uint32, chunks ...chunk) []byte {
	n := commonHeaderLen
	for _, c := range chunks {
		n += padded(4 + len(c.value))
	}
	pkt := make([]byte, commonHeaderLen, n)
	binary.BigEndian.PutUint16(pkt[0:2], src)
	binary.BigEndian.PutUint16(pkt[2:4], dst)
	binary.BigEndian.PutUint32(pkt[4:8], tag)
	for _, c := range chunks {
		pkt = appendChunk(pkt, c.typ, c.flags, c.value)
	}
	putChecksum(pkt)
	return pkt
}

func appendChunk(dst []byte, typ, flags byte, value []byte) []byte {
	n := 4 + len(value)
	dst = append(dst, typ, flags, byte(n>>8), byte(n))
	dst = append(dst, value...)
	for len(dst)%4 != 0 {
		dst = append(dst, 0)
	}
	return dst
}

func appendParam(dst []byte, typ uint16, value []byte) []byte {
	n := 4 + len(value)
	dst = append(dst, byte(typ>>8), byte(typ), byte(n>>8), byte(n))
	dst = append(dst, value...)
	for len(dst)%4 != 0 {
		dst = append(dst, 0)
	}
	return dst
}

func parsePacket(pkt []byte) (header, []chunk, error) {
	if len(pkt) < commonHeaderLen {
		return header{}, nil, fmt.Errorf("sctp: packet is %d bytes", len(pkt))
	}
	h := header{
		src: binary.BigEndian.Uint16(pkt[0:2]),
		dst: binary.BigEndian.Uint16(pkt[2:4]),
		tag: binary.BigEndian.Uint32(pkt[4:8]),
	}
	off := commonHeaderLen
	var chunks []chunk
	for off+4 <= len(pkt) {
		typ := pkt[off]
		flags := pkt[off+1]
		n := int(binary.BigEndian.Uint16(pkt[off+2 : off+4]))
		if n < 4 || off+n > len(pkt) {
			return header{}, nil, fmt.Errorf("sctp: chunk length %d at %d", n, off)
		}
		value := make([]byte, n-4)
		copy(value, pkt[off+4:off+n])
		chunks = append(chunks, chunk{typ: typ, flags: flags, value: value})
		off += padded(n)
	}
	return h, chunks, nil
}

func padded(n int) int { return (n + 3) &^ 3 }

func putUint32(v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return b[:]
}

func walkParams(b []byte, fn func(typ uint16, val []byte)) error {
	for len(b) > 0 {
		if len(b) < 4 {
			return fmt.Errorf("sctp: short parameter")
		}
		typ := binary.BigEndian.Uint16(b[0:2])
		n := int(binary.BigEndian.Uint16(b[2:4]))
		if n < 4 || n > len(b) {
			return fmt.Errorf("sctp: parameter length %d", n)
		}
		fn(typ, b[4:n])
		b = b[padded(n):]
	}
	return nil
}

// tsnBefore reports whether a is earlier than b in the TSN serial number space.
func tsnBefore(a, b uint32) bool { return int32(a-b) < 0 }

func tsnAfter(a, b uint32) bool { return int32(a-b) > 0 }
