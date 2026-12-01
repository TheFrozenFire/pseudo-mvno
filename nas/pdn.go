package nas

import (
	"errors"
	"fmt"
	"net"
)

const (
	esmPD = 0x02

	pdnConnectivityRequest = 0xd0
	activateDefaultBearer  = 0xc1
	activateDefaultAccept  = 0xc2

	initialRequest = 1
	pdnTypeIPv4    = 1

	apnIEI = 0x28
)

// PDNRequest is a PDN connectivity request for one IPv4 access point.
type PDNRequest struct {
	PTI byte
	APN string
}

// DefaultBearer is the network's acceptance of a PDN connectivity request.
// It assigns the bearer identity, the QCI, and the handset's IPv4 address.
type DefaultBearer struct {
	BearerID byte
	PTI      byte
	QCI      byte
	APN      string
	Addr     net.IP
}

// PDNConnectivityRequest builds an ESM PDN connectivity request.
// pti is the procedure transaction identity, 1 to 254. The request asks for
// an initial IPv4 connection to apn.
func PDNConnectivityRequest(pti byte, apn string) ([]byte, error) {
	if pti == 0 || pti == 255 {
		return nil, fmt.Errorf("procedure transaction identity %d", pti)
	}
	labels, err := encodeAPN(apn)
	if err != nil {
		return nil, err
	}
	if len(labels) > 255 {
		return nil, fmt.Errorf("APN %q", apn)
	}
	pdu := []byte{esmPD, pti, pdnConnectivityRequest, pdnTypeIPv4<<4 | initialRequest, apnIEI, byte(len(labels))}
	return append(pdu, labels...), nil
}

// ParsePDNConnectivityRequest reads a PDN connectivity request.
func ParsePDNConnectivityRequest(pdu []byte) (PDNRequest, error) {
	if len(pdu) < 6 || pdu[0] != esmPD || pdu[2] != pdnConnectivityRequest {
		return PDNRequest{}, errors.New("not a PDN connectivity request")
	}
	if pdu[1] == 0 || pdu[1] == 255 {
		return PDNRequest{}, errors.New("procedure transaction identity is missing")
	}
	if pdu[3] != pdnTypeIPv4<<4|initialRequest {
		return PDNRequest{}, errors.New("PDN request is not an initial IPv4 request")
	}
	if pdu[4] != apnIEI {
		return PDNRequest{}, errors.New("PDN request has no access point")
	}
	n := int(pdu[5])
	if len(pdu) != 6+n {
		return PDNRequest{}, errors.New("PDN request is truncated")
	}
	apn, err := decodeAPN(pdu[6:])
	if err != nil {
		return PDNRequest{}, err
	}
	return PDNRequest{PTI: pdu[1], APN: apn}, nil
}

// ActivateDefaultBearerRequest builds the request that opens one default bearer.
func ActivateDefaultBearerRequest(bearerID, pti, qci byte, apn string, addr net.IP) ([]byte, error) {
	if bearerID < 5 || bearerID > 15 {
		return nil, fmt.Errorf("bearer identity %d", bearerID)
	}
	if pti == 0 || pti == 255 {
		return nil, fmt.Errorf("procedure transaction identity %d", pti)
	}
	if qci == 0 {
		return nil, errors.New("QCI is required")
	}
	labels, err := encodeAPN(apn)
	if err != nil {
		return nil, err
	}
	ip := addr.To4()
	if ip == nil {
		return nil, errors.New("bearer address must be IPv4")
	}
	pdu := []byte{bearerID<<4 | esmPD, pti, activateDefaultBearer, 1, qci, byte(len(labels))}
	pdu = append(pdu, labels...)
	pdu = append(pdu, 5, pdnTypeIPv4)
	pdu = append(pdu, ip...)
	return pdu, nil
}

// ParseActivateDefaultBearer reads an activate default EPS bearer context request.
func ParseActivateDefaultBearer(pdu []byte) (DefaultBearer, error) {
	if len(pdu) < 8 || pdu[0]&0x0f != esmPD || pdu[2] != activateDefaultBearer {
		return DefaultBearer{}, errors.New("not an activate default bearer request")
	}
	id := pdu[0] >> 4
	if id < 5 || id > 15 || pdu[1] == 0 || pdu[1] == 255 {
		return DefaultBearer{}, errors.New("bearer identity is missing")
	}
	if pdu[3] != 1 {
		return DefaultBearer{}, errors.New("bearer QoS is malformed")
	}
	qci := pdu[4]
	n := int(pdu[5])
	if qci == 0 || len(pdu) < 6+n+6 {
		return DefaultBearer{}, errors.New("activate default bearer request is truncated")
	}
	apn, err := decodeAPN(pdu[6 : 6+n])
	if err != nil {
		return DefaultBearer{}, err
	}
	addrAt := 6 + n
	if int(pdu[addrAt]) != 5 || pdu[addrAt+1] != pdnTypeIPv4 || len(pdu) != addrAt+6 {
		return DefaultBearer{}, errors.New("PDN address is malformed")
	}
	return DefaultBearer{
		BearerID: id,
		PTI:      pdu[1],
		QCI:      qci,
		APN:      apn,
		Addr:     append(net.IP(nil), pdu[addrAt+2:addrAt+6]...),
	}, nil
}

// ActivateDefaultBearerAccept is the handset's acceptance of one default bearer.
func ActivateDefaultBearerAccept(bearerID, pti byte) ([]byte, error) {
	if bearerID < 5 || bearerID > 15 {
		return nil, fmt.Errorf("bearer identity %d", bearerID)
	}
	if pti == 0 || pti == 255 {
		return nil, fmt.Errorf("procedure transaction identity %d", pti)
	}
	return []byte{bearerID<<4 | esmPD, pti, activateDefaultAccept}, nil
}

// ParseActivateDefaultBearerAccept reads the handset's acceptance.
func ParseActivateDefaultBearerAccept(pdu []byte) (bearerID, pti byte, err error) {
	if len(pdu) != 3 || pdu[0]&0x0f != esmPD || pdu[2] != activateDefaultAccept {
		return 0, 0, errors.New("not an activate default bearer accept")
	}
	id := pdu[0] >> 4
	if id < 5 || id > 15 || pdu[1] == 0 || pdu[1] == 255 {
		return 0, 0, errors.New("bearer identity is missing")
	}
	return id, pdu[1], nil
}

func encodeAPN(apn string) ([]byte, error) {
	if apn == "" {
		return nil, errors.New("APN is required")
	}
	var b []byte
	start := 0
	for i := 0; i <= len(apn); i++ {
		if i != len(apn) && apn[i] != '.' {
			continue
		}
		label := apn[start:i]
		if label == "" || len(label) > 63 {
			return nil, fmt.Errorf("APN %q", apn)
		}
		b = append(b, byte(len(label)))
		b = append(b, label...)
		start = i + 1
	}
	return b, nil
}

func decodeAPN(b []byte) (string, error) {
	if len(b) == 0 {
		return "", errors.New("APN is missing")
	}
	var apn string
	for len(b) > 0 {
		n := int(b[0])
		b = b[1:]
		if n == 0 || len(b) < n {
			return "", errors.New("APN is malformed")
		}
		if apn != "" {
			apn += "."
		}
		apn += string(b[:n])
		b = b[n:]
	}
	return apn, nil
}
