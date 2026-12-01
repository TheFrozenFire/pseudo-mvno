// Package sctp implements a single-homed SCTP association over a datagram
// net.PacketConn.
//
// The association speaks the exchange Diameter runs on: INIT, INIT-ACK,
// COOKIE-ECHO, COOKIE-ACK, ordered DATA with reassembly, selective ack,
// heartbeat, and shutdown. Conn is a byte stream, so a Diameter message is
// read with ordinary net.Conn reads. A user message larger than the path
// MTU is fragmented and reassembled before those reads see it.
//
// Each SCTP packet is one datagram. The checksum is CRC32c stored
// little-endian, which is the encoding deployed stacks put on the wire.
// There is no kernel SCTP socket and no UDP encapsulation header. The
// remote address of the PacketConn identifies the association.
package sctp
