package bundle

import (
	"crypto/subtle"
	"errors"

	"github.com/TheFrozenFire/pseudo-mvno/aka"
)

const (
	swOK        = 0x9000
	swMACFail   = 0x9862
	swNoKey     = 0x6985
	authCLA     = 0x00
	authINS     = 0x88
	authP2EPS   = 0x81
	authSuccess = 0xdb
	authSynch   = 0xdc
)

// Authenticate runs the USIM AUTHENTICATE command on the enabled profile,
// in the 3G/EPS security context. apdu is the command APDU. The returned
// bytes are the response APDU, including the status word. A MAC failure and
// a synchronisation failure are response status, not an error.
func (c *EUICC) Authenticate(apdu []byte) ([]byte, error) {
	p, ok := c.profiles[c.enabled]
	if !ok || !p.keyed {
		return status(swNoKey), nil
	}
	rand, autn, err := parseAuthenticate(apdu)
	if err != nil {
		return nil, err
	}
	// f5 takes only RAND, so the sequence number can be recovered before the MAC check.
	out, err := aka.Compute(p.k, p.opc, rand, make([]byte, 6), []byte{0, 0})
	if err != nil {
		return nil, err
	}
	sqn := make([]byte, 6)
	for i := range sqn {
		sqn[i] = autn[i] ^ out.AK[i]
	}
	seq, ind, err := aka.DecodeSQN(sqn)
	if err != nil {
		return nil, err
	}
	mac := akaMAC(p.k, p.opc, rand, sqn, autn[6:8])
	if subtle.ConstantTimeCompare(mac, autn[8:16]) != 1 {
		return status(swMACFail), nil
	}
	if !aka.Accept(&p.seq, seq, ind) {
		return append(auts(p, rand), statusBytes(swOK)...), nil
	}
	fresh, err := aka.Compute(p.k, p.opc, rand, sqn, autn[6:8])
	if err != nil {
		return nil, err
	}
	body := []byte{authSuccess, byte(len(fresh.RES))}
	body = append(body, fresh.RES...)
	body = append(body, byte(len(fresh.CK)))
	body = append(body, fresh.CK...)
	body = append(body, byte(len(fresh.IK)))
	body = append(body, fresh.IK...)
	return append(body, statusBytes(swOK)...), nil
}

func akaMAC(k, opc, rand, sqn, amf []byte) []byte {
	out, err := aka.Compute(k, opc, rand, sqn, amf)
	if err != nil {
		return make([]byte, 8)
	}
	return out.MACA
}

func auts(p *profile, rand []byte) []byte {
	seq, ind := aka.Highest(p.seq)
	sqn, err := aka.EncodeSQN(seq, ind)
	if err != nil {
		sqn = make([]byte, 6)
	}
	out, err := aka.Compute(p.k, p.opc, rand, sqn, []byte{0, 0})
	if err != nil {
		return []byte{authSynch, 14}
	}
	concealed := make([]byte, 6)
	for i := range concealed {
		concealed[i] = sqn[i] ^ out.AKStar[i]
	}
	body := []byte{authSynch, 14}
	body = append(body, concealed...)
	body = append(body, out.MACS...)
	return body
}

func parseAuthenticate(apdu []byte) (rand, autn []byte, err error) {
	if len(apdu) < 5 || apdu[0] != authCLA || apdu[1] != authINS || apdu[2] != 0x00 || apdu[3] != authP2EPS {
		return nil, nil, errors.New("not an EPS AUTHENTICATE command")
	}
	lc := int(apdu[4])
	if len(apdu) < 5+lc || lc != 34 {
		return nil, nil, errors.New("AUTHENTICATE data is RAND and AUTN")
	}
	body := apdu[5 : 5+lc]
	if body[0] != 16 || body[17] != 16 {
		return nil, nil, errors.New("AUTHENTICATE data is RAND and AUTN")
	}
	return append([]byte(nil), body[1:17]...), append([]byte(nil), body[18:34]...), nil
}

func status(sw uint16) []byte { return statusBytes(sw) }

func statusBytes(sw uint16) []byte { return []byte{byte(sw >> 8), byte(sw)} }
