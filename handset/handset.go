// Package handset is the mobile equipment. It asks the eUICC to answer an
// authentication challenge and derives KASME itself. It does not speak Diameter.
package handset

import (
	"context"
	"errors"
	"net"

	"github.com/TheFrozenFire/pseudo-mvno/aka"
	"github.com/TheFrozenFire/pseudo-mvno/handset/bundle"
	"github.com/TheFrozenFire/pseudo-mvno/nas"
	"github.com/TheFrozenFire/pseudo-mvno/tower"
)

// Handset is the mobile equipment attached to one eUICC.
type Handset struct {
	Card *bundle.EUICC

	serving []byte
	kasme   []byte
}

// Attach asks the tower to register this handset. The tower sends the
// authentication challenge here, and sends Update-Location only after the
// eUICC's response matches.
func (h *Handset) Attach(ctx context.Context, tw *tower.Tower) error {
	if h.Card == nil {
		return errors.New("handset has no eUICC")
	}
	if len(tw.VisitedPLMN) != 3 {
		return errors.New("serving network is 3 bytes")
	}
	h.serving = append([]byte(nil), tw.VisitedPLMN...)
	_, err := tw.Attach(ctx, h)
	return err
}

// IMSI returns the IMSI of the enabled profile.
func (h *Handset) IMSI() (string, error) {
	if h.Card == nil {
		return "", errors.New("handset has no eUICC")
	}
	profile, ok := h.Card.Enabled()
	if !ok {
		return "", bundle.ErrNoEnabledProfile
	}
	return profile.IMSI, nil
}

// NAS answers one authentication message from the tower.
func (h *Handset) NAS(pdu []byte) ([]byte, error) {
	if len(pdu) >= 2 && pdu[1] == 0x52 {
		return h.challenge(pdu)
	}
	return nil, errors.New("unexpected NAS message")
}

// KASME returns the ASME key this handset derived, after it accepted a challenge.
func (h *Handset) KASME() ([]byte, bool) {
	if h.kasme == nil {
		return nil, false
	}
	return append([]byte(nil), h.kasme...), true
}

func (h *Handset) challenge(pdu []byte) ([]byte, error) {
	_, rand, autn, err := nas.ParseAuthenticationRequest(pdu)
	if err != nil {
		return nil, err
	}
	if len(h.serving) != 3 {
		return nil, errors.New("handset has no serving network")
	}
	if autn[6]&0x80 == 0 {
		return nas.AuthenticationFailure(nas.CauseNonEPSAuthenticationUnacceptable, nil)
	}
	apdu := authenticateCommand(rand, autn)
	resp, err := h.Card.Authenticate(apdu)
	if err != nil {
		return nil, err
	}
	if len(resp) < 2 {
		return nil, errors.New("eUICC response has no status word")
	}
	sw := uint16(resp[len(resp)-2])<<8 | uint16(resp[len(resp)-1])
	body := resp[:len(resp)-2]
	switch sw {
	case 0x9862:
		return nas.AuthenticationFailure(nas.CauseMACFailure, nil)
	case 0x6985:
		return nil, errors.New("eUICC has no key for the enabled profile")
	case 0x9000:
	default:
		return nil, errors.New("eUICC rejected AUTHENTICATE")
	}
	if len(body) == 0 {
		return nil, errors.New("eUICC response is empty")
	}
	switch body[0] {
	case 0xdc:
		if len(body) != 16 || body[1] != 14 {
			return nil, errors.New("eUICC synchronisation failure is malformed")
		}
		return nas.AuthenticationFailure(nas.CauseSynchFailure, body[2:])
	case 0xdb:
		res, ck, ik, err := parseCardSuccess(body)
		if err != nil {
			return nil, err
		}
		kasme, err := aka.KASME(ck, ik, h.serving, autn[:6])
		for i := range ck {
			ck[i] = 0
		}
		for i := range ik {
			ik[i] = 0
		}
		if err != nil {
			return nil, err
		}
		h.kasme = kasme
		return nas.AuthenticationResponse(res)
	default:
		return nil, errors.New("eUICC response tag is not an authentication result")
	}
}

func authenticateCommand(rand, autn []byte) []byte {
	apdu := make([]byte, 0, 40)
	apdu = append(apdu, 0x00, 0x88, 0x00, 0x81, 34)
	apdu = append(apdu, 16)
	apdu = append(apdu, rand...)
	apdu = append(apdu, 16)
	apdu = append(apdu, autn...)
	apdu = append(apdu, 0x00)
	return apdu
}

func parseCardSuccess(body []byte) (res, ck, ik []byte, err error) {
	if len(body) < 2 || body[0] != 0xdb {
		return nil, nil, nil, errors.New("eUICC success tag is missing")
	}
	n := int(body[1])
	if n < 4 || n > 16 || len(body) < 2+n+1 {
		return nil, nil, nil, errors.New("eUICC RES is malformed")
	}
	res = append([]byte(nil), body[2:2+n]...)
	rest := body[2+n:]
	ck, rest, err = takeBlock(rest, 16)
	if err != nil {
		return nil, nil, nil, err
	}
	ik, rest, err = takeBlock(rest, 16)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(rest) != 0 {
		return nil, nil, nil, errors.New("eUICC success has extra bytes")
	}
	return res, ck, ik, nil
}

func takeBlock(b []byte, n int) (field, rest []byte, err error) {
	if len(b) < 1+n || int(b[0]) != n {
		return nil, nil, errors.New("eUICC key block is malformed")
	}
	return append([]byte(nil), b[1:1+n]...), b[1+n:], nil
}

// Send asks the tower to carry payload to dst on the open user-plane session.
func (h *Handset) Send(ctx context.Context, tw *tower.Tower, dst net.IP, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	imsi, err := h.IMSI()
	if err != nil {
		return err
	}
	return tw.SendUser(imsi, dst, payload)
}

// Receive returns the next payload the gateway sent to this handset.
func (h *Handset) Receive(ctx context.Context, tw *tower.Tower) ([]byte, error) {
	imsi, err := h.IMSI()
	if err != nil {
		return nil, err
	}
	return tw.ReceiveUser(ctx, imsi)
}
