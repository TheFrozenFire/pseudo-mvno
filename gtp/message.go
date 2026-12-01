// Package gtp is one PDN connection between a tower and the home gateway.
//
// The connection opens with a GTPv2-C Create Session message carrying the
// IMSI, the access point, the bearer QoS, the aggregate bitrate, and the
// tower's user-plane TEID. The gateway answers with its TEID and the IPv4
// address it assigned. Those two TEIDs label the GTP-U tunnel. Subscriber
// packets are GTPv1-U G-PDUs whose payload is one IPv4 datagram. Each
// message is one write.
package gtp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

const (
	gtpv2Flags = 0x48
	gtpv1Flags = 0x30

	// CreateSessionRequest and CreateSessionResponse are the GTPv2-C message types.
	CreateSessionRequest  = 32
	CreateSessionResponse = 33

	// GPDU is the GTPv1-U message that carries one IP datagram.
	GPDU = 255

	// CauseAccepted is the GTPv2-C cause "request accepted".
	CauseAccepted = 16
	// CauseNoResources is "no resources available".
	CauseNoResources = 73
	// CauseUnknownAPN is "missing or unknown APN".
	CauseUnknownAPN = 78

	ieIMSI      = 1
	ieCause     = 2
	ieAPN       = 71
	ieAMBR      = 72
	iePAA       = 79
	ieBearerQoS = 80
	ieFTEID     = 87

	// SGWUser and PGWUser are the S5/S8 user-plane interface types.
	SGWUser = 4
	PGWUser = 5

	ipv4Flag = 0x80
	pdnIPv4  = 1
)

// Message is one GTP message.
type Message struct {
	Version int
	Type    uint8
	TEID    uint32
	Seq     uint32
	Payload []byte
}

// Read reads one GTP message. The version and flags must be the short form
// this package writes: GTPv2-C with a TEID, or GTPv1-U without extension fields.
func Read(r io.Reader) (Message, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return Message{}, err
	}
	n := int(binary.BigEndian.Uint16(head[2:4]))
	switch head[0] {
	case gtpv2Flags:
		if n < 8 {
			return Message{}, fmt.Errorf("gtp: v2 length %d", n)
		}
		rest := make([]byte, n)
		if _, err := io.ReadFull(r, rest); err != nil {
			return Message{}, err
		}
		return Message{
			Version: 2,
			Type:    head[1],
			TEID:    binary.BigEndian.Uint32(rest[0:4]),
			Seq:     uint32(rest[4])<<16 | uint32(rest[5])<<8 | uint32(rest[6]),
			Payload: append([]byte(nil), rest[8:]...),
		}, nil
	case gtpv1Flags:
		restTEID := make([]byte, 4)
		if _, err := io.ReadFull(r, restTEID); err != nil {
			return Message{}, err
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return Message{}, err
		}
		return Message{
			Version: 1,
			Type:    head[1],
			TEID:    binary.BigEndian.Uint32(restTEID),
			Payload: payload,
		}, nil
	default:
		return Message{}, fmt.Errorf("gtp: unsupported header 0x%02x", head[0])
	}
}

// Write writes m as one chunk.
func Write(w io.Writer, m Message) error {
	b, err := m.Marshal()
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// Marshal encodes m.
func (m Message) Marshal() ([]byte, error) {
	switch m.Version {
	case 2:
		if m.Seq > 0xffffff {
			return nil, fmt.Errorf("gtp: sequence %d", m.Seq)
		}
		rest := 8 + len(m.Payload)
		if rest > 0xffff {
			return nil, errors.New("gtp: message too long")
		}
		b := make([]byte, 4+rest)
		b[0] = gtpv2Flags
		b[1] = m.Type
		binary.BigEndian.PutUint16(b[2:4], uint16(rest))
		binary.BigEndian.PutUint32(b[4:8], m.TEID)
		b[8] = byte(m.Seq >> 16)
		b[9] = byte(m.Seq >> 8)
		b[10] = byte(m.Seq)
		copy(b[12:], m.Payload)
		return b, nil
	case 1:
		if len(m.Payload) > 0xffff {
			return nil, errors.New("gtp: message too long")
		}
		b := make([]byte, 8+len(m.Payload))
		b[0] = gtpv1Flags
		b[1] = m.Type
		binary.BigEndian.PutUint16(b[2:4], uint16(len(m.Payload)))
		binary.BigEndian.PutUint32(b[4:8], m.TEID)
		copy(b[8:], m.Payload)
		return b, nil
	default:
		return nil, fmt.Errorf("gtp: version %d", m.Version)
	}
}

// BearerQoS is the default bearer's class and its allocation-retention priority.
// Preempt and Vulnerable follow the GTPv2-C encoding: true means that flag is enabled.
type BearerQoS struct {
	QCI        uint8
	Priority   uint8
	Preempt    bool
	Vulnerable bool
}

// SessionRequest is the tower's request to open one PDN connection.
// UplinkKbps and DownlinkKbps are the APN aggregate bit rates.
type SessionRequest struct {
	IMSI         string
	APN          string
	TEID         uint32
	Addr         net.IP
	QoS          BearerQoS
	UplinkKbps   uint32
	DownlinkKbps uint32
}

// SessionResponse is the gateway's answer. UE is the address the handset uses.
type SessionResponse struct {
	Cause uint8
	TEID  uint32
	Addr  net.IP
	UE    net.IP
}

// SessionRequestMessage encodes a Create Session Request. The header TEID is 0.
func SessionRequestMessage(r SessionRequest, seq uint32) (Message, error) {
	if err := checkIMSI(r.IMSI); err != nil {
		return Message{}, err
	}
	apn, err := encodeAPN(r.APN)
	if err != nil {
		return Message{}, err
	}
	addr := r.Addr.To4()
	if addr == nil {
		return Message{}, errors.New("gtp: session address must be IPv4")
	}
	qos, err := encodeBearerQoS(r.QoS)
	if err != nil {
		return Message{}, err
	}
	var body []byte
	body = appendIE(body, ieIMSI, encodeIMSI(r.IMSI))
	body = appendIE(body, ieAPN, apn)
	body = appendIE(body, ieAMBR, encodeAMBR(r.UplinkKbps, r.DownlinkKbps))
	body = appendIE(body, ieBearerQoS, qos)
	body = appendIE(body, ieFTEID, encodeFTEID(SGWUser, r.TEID, addr))
	return Message{Version: 2, Type: CreateSessionRequest, Seq: seq, Payload: body}, nil
}

// ParseSessionRequest reads a Create Session Request.
func ParseSessionRequest(m Message) (SessionRequest, error) {
	if m.Version != 2 || m.Type != CreateSessionRequest {
		return SessionRequest{}, errors.New("gtp: not a create session request")
	}
	ies, err := parseIEs(m.Payload)
	if err != nil {
		return SessionRequest{}, err
	}
	imsi, err := decodeIMSI(ies[ieIMSI])
	if err != nil {
		return SessionRequest{}, err
	}
	apn, err := decodeAPN(ies[ieAPN])
	if err != nil {
		return SessionRequest{}, err
	}
	qos, err := decodeBearerQoS(ies[ieBearerQoS])
	if err != nil {
		return SessionRequest{}, err
	}
	ul, dl, err := decodeAMBR(ies[ieAMBR])
	if err != nil {
		return SessionRequest{}, err
	}
	iface, teid, addr, err := decodeFTEID(ies[ieFTEID])
	if err != nil {
		return SessionRequest{}, err
	}
	if iface != SGWUser {
		return SessionRequest{}, fmt.Errorf("gtp: F-TEID interface %d", iface)
	}
	return SessionRequest{
		IMSI: imsi, APN: apn, TEID: teid, Addr: addr,
		QoS: qos, UplinkKbps: ul, DownlinkKbps: dl,
	}, nil
}

// SessionResponseMessage encodes a Create Session Response addressed to teid.
func SessionResponseMessage(r SessionResponse, teid, seq uint32) (Message, error) {
	addr := r.Addr.To4()
	ue := r.UE.To4()
	if addr == nil || ue == nil {
		return Message{}, errors.New("gtp: session address must be IPv4")
	}
	var body []byte
	body = appendIE(body, ieCause, []byte{r.Cause, 0})
	body = appendIE(body, ieFTEID, encodeFTEID(PGWUser, r.TEID, addr))
	body = appendIE(body, iePAA, append([]byte{pdnIPv4}, ue...))
	return Message{Version: 2, Type: CreateSessionResponse, TEID: teid, Seq: seq, Payload: body}, nil
}

// ParseSessionResponse reads a Create Session Response.
func ParseSessionResponse(m Message) (SessionResponse, error) {
	if m.Version != 2 || m.Type != CreateSessionResponse {
		return SessionResponse{}, errors.New("gtp: not a create session response")
	}
	ies, err := parseIEs(m.Payload)
	if err != nil {
		return SessionResponse{}, err
	}
	cause := ies[ieCause]
	if len(cause) < 1 {
		return SessionResponse{}, errors.New("gtp: response has no cause")
	}
	if cause[0] != CauseAccepted {
		return SessionResponse{Cause: cause[0]}, nil
	}
	iface, teid, addr, err := decodeFTEID(ies[ieFTEID])
	if err != nil {
		return SessionResponse{}, err
	}
	if iface != PGWUser {
		return SessionResponse{}, fmt.Errorf("gtp: F-TEID interface %d", iface)
	}
	ue, err := decodePAA(ies[iePAA])
	if err != nil {
		return SessionResponse{}, err
	}
	return SessionResponse{Cause: cause[0], TEID: teid, Addr: addr, UE: ue}, nil
}

// TPDU wraps one IPv4 datagram in a G-PDU addressed to teid.
func TPDU(teid uint32, packet []byte) Message {
	return Message{Version: 1, Type: GPDU, TEID: teid, Payload: append([]byte(nil), packet...)}
}

// IPv4 builds one datagram. proto 253 carries the subscriber payload.
func IPv4(src, dst net.IP, payload []byte) ([]byte, error) {
	s := src.To4()
	d := dst.To4()
	if s == nil || d == nil {
		return nil, errors.New("gtp: packet address must be IPv4")
	}
	if len(payload) > 65535-20 {
		return nil, errors.New("gtp: packet too long")
	}
	b := make([]byte, 20+len(payload))
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	b[8] = 64
	b[9] = 253
	copy(b[12:16], s)
	copy(b[16:20], d)
	copy(b[20:], payload)
	binary.BigEndian.PutUint16(b[10:12], checksum(b[:20]))
	return b, nil
}

// ParseIPv4 checks the header and returns the addresses and payload.
func ParseIPv4(b []byte) (src, dst net.IP, payload []byte, err error) {
	if len(b) < 20 || b[0] != 0x45 {
		return nil, nil, nil, errors.New("gtp: not an IPv4 packet")
	}
	total := int(binary.BigEndian.Uint16(b[2:4]))
	if total != len(b) || total < 20 {
		return nil, nil, nil, errors.New("gtp: IPv4 length")
	}
	if checksum(b[:20]) != 0 {
		return nil, nil, nil, errors.New("gtp: IPv4 checksum")
	}
	src = append(net.IP(nil), b[12:16]...)
	dst = append(net.IP(nil), b[16:20]...)
	payload = append([]byte(nil), b[20:]...)
	return src, dst, payload, nil
}

func appendIE(dst []byte, typ uint8, value []byte) []byte {
	dst = append(dst, typ, 0, 0, 0)
	binary.BigEndian.PutUint16(dst[len(dst)-3:len(dst)-1], uint16(len(value)))
	return append(dst, value...)
}

func parseIEs(b []byte) (map[uint8][]byte, error) {
	ies := map[uint8][]byte{}
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, errors.New("gtp: truncated IE")
		}
		n := int(binary.BigEndian.Uint16(b[1:3]))
		if len(b) < 4+n {
			return nil, errors.New("gtp: truncated IE")
		}
		ies[b[0]] = append([]byte(nil), b[4:4+n]...)
		b = b[4+n:]
	}
	return ies, nil
}

func encodeIMSI(imsi string) []byte {
	digits := []byte(imsi)
	if len(digits)%2 == 1 {
		digits = append(digits, 'F')
	}
	out := make([]byte, len(digits)/2)
	for i := 0; i < len(out); i++ {
		out[i] = nibble(digits[2*i]) | nibble(digits[2*i+1])<<4
	}
	return out
}

func decodeIMSI(b []byte) (string, error) {
	if len(b) == 0 {
		return "", errors.New("gtp: IMSI is missing")
	}
	var digits []byte
	for _, c := range b {
		digits = append(digits, unnibble(c&0x0f), unnibble(c>>4))
	}
	if digits[len(digits)-1] == 'F' {
		digits = digits[:len(digits)-1]
	}
	s := string(digits)
	if err := checkIMSI(s); err != nil {
		return "", err
	}
	return s, nil
}

func nibble(d byte) byte {
	if d == 'F' {
		return 0x0f
	}
	return d - '0'
}

func unnibble(n byte) byte {
	if n == 0x0f {
		return 'F'
	}
	return '0' + n
}

func checkIMSI(s string) error {
	if s == "" || len(s) > 15 {
		return fmt.Errorf("gtp: IMSI %q is not 1 to 15 digits", s)
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return fmt.Errorf("gtp: IMSI %q is not 1 to 15 digits", s)
		}
	}
	return nil
}

func encodeAPN(apn string) ([]byte, error) {
	if apn == "" {
		return nil, errors.New("gtp: APN is required")
	}
	var b []byte
	for _, label := range strings.Split(apn, ".") {
		if label == "" || len(label) > 63 {
			return nil, fmt.Errorf("gtp: APN %q", apn)
		}
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	return b, nil
}

func decodeAPN(b []byte) (string, error) {
	if len(b) == 0 {
		return "", errors.New("gtp: APN is missing")
	}
	var labels []string
	for len(b) > 0 {
		n := int(b[0])
		b = b[1:]
		if n == 0 || len(b) < n {
			return "", errors.New("gtp: APN")
		}
		labels = append(labels, string(b[:n]))
		b = b[n:]
	}
	return strings.Join(labels, "."), nil
}

func encodeBearerQoS(q BearerQoS) ([]byte, error) {
	if q.QCI == 0 || q.Priority < 1 || q.Priority > 15 {
		return nil, errors.New("gtp: bearer QoS")
	}
	b := make([]byte, 22)
	b[0] = (q.Priority & 0x0f) << 2
	if !q.Preempt {
		b[0] |= 0x40
	}
	if !q.Vulnerable {
		b[0] |= 0x01
	}
	b[1] = q.QCI
	return b, nil
}

func decodeBearerQoS(b []byte) (BearerQoS, error) {
	if len(b) != 22 || b[1] == 0 {
		return BearerQoS{}, errors.New("gtp: bearer QoS")
	}
	priority := (b[0] >> 2) & 0x0f
	if priority < 1 || priority > 15 {
		return BearerQoS{}, errors.New("gtp: bearer QoS")
	}
	return BearerQoS{
		QCI:        b[1],
		Priority:   priority,
		Preempt:    b[0]&0x40 == 0,
		Vulnerable: b[0]&0x01 == 0,
	}, nil
}

func encodeAMBR(uplink, downlink uint32) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint32(b[0:4], uplink)
	binary.BigEndian.PutUint32(b[4:8], downlink)
	return b
}

func decodeAMBR(b []byte) (uplink, downlink uint32, err error) {
	if len(b) != 8 {
		return 0, 0, errors.New("gtp: APN-AMBR")
	}
	return binary.BigEndian.Uint32(b[0:4]), binary.BigEndian.Uint32(b[4:8]), nil
}

func encodeFTEID(iface uint8, teid uint32, addr net.IP) []byte {
	b := make([]byte, 9)
	b[0] = ipv4Flag | iface
	binary.BigEndian.PutUint32(b[1:5], teid)
	copy(b[5:9], addr.To4())
	return b
}

func decodeFTEID(b []byte) (iface uint8, teid uint32, addr net.IP, err error) {
	if len(b) != 9 || b[0]&ipv4Flag == 0 {
		return 0, 0, nil, errors.New("gtp: F-TEID")
	}
	iface = b[0] & 0x3f
	teid = binary.BigEndian.Uint32(b[1:5])
	addr = append(net.IP(nil), b[5:9]...)
	return iface, teid, addr, nil
}

func decodePAA(b []byte) (net.IP, error) {
	if len(b) != 5 || b[0] != pdnIPv4 {
		return nil, errors.New("gtp: PDN address")
	}
	return append(net.IP(nil), b[1:5]...), nil
}

func checksum(h []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(h); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(h[i:]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
