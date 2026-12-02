// Package handset is the mobile equipment. It asks the eUICC to answer an
// authentication challenge and derives KASME itself. It does not speak Diameter.
//
// Bundle is the radio profile the handset OS selected. It names the default
// access point and, when IMS is configured, the IMS access point. Attach
// requests a PDN connection for each. The tower opens one GTP-U tunnel per
// connection. The carrier app publishes a separate configuration after the
// profile grants it privilege. Attach does not read that configuration.
package handset

import (
	"context"
	"errors"
	"net"

	"github.com/TheFrozenFire/pseudo-mvno/aka"
	"github.com/TheFrozenFire/pseudo-mvno/handset/app"
	"github.com/TheFrozenFire/pseudo-mvno/handset/bundle"
	"github.com/TheFrozenFire/pseudo-mvno/nas"
)

// Visited is the network the handset registers with. The handset asks it to
// attach and to open bearers. It does not speak Diameter.
type Visited interface {
	ServingPLMN() []byte
	Attach(context.Context, nas.UE) error
	RequestPDN(imsi string, pdu []byte) error
	OpenUserPlane(ctx context.Context, conn net.Conn, imsi, apn string) (net.IP, []byte, error)
	ConfirmBearer(imsi, apn string, pdu []byte) error
	CloseSession(imsi, apn string)
	SendUser(imsi string, dst net.IP, payload []byte) error
	ReceiveUser(ctx context.Context, imsi, apn string) ([]byte, error)
}

// Bearer is one default bearer the network has activated.
type Bearer struct {
	ID   byte
	APN  string
	QCI  byte
	Addr net.IP
}

// Handset is the mobile equipment attached to one eUICC.
type Handset struct {
	Card   *bundle.EUICC
	Bundle bundle.Bundle
	// App is the carrier application. Attach does not consult it.
	App *app.App

	serving []byte
	kasme   []byte
	apn     string
	imsAPN  string
	bearers map[string]Bearer
}

// Attach asks the tower to register this handset. The tower sends the
// authentication challenge here, and sends Update-Location only after the
// eUICC's response matches. The handset then requests the access points
// named by the OS radio profile.
func (h *Handset) Attach(ctx context.Context, tw Visited) error {
	if h.Card == nil {
		return errors.New("handset has no eUICC")
	}
	plmn := tw.ServingPLMN()
	if len(plmn) != 3 {
		return errors.New("serving network is 3 bytes")
	}
	settings, err := h.Bundle.Settings(h.Card)
	if err != nil {
		return err
	}
	h.serving = append([]byte(nil), plmn...)
	h.apn = settings.APN
	h.imsAPN = settings.IMSAPN
	if err := tw.Attach(ctx, h); err != nil {
		return err
	}
	imsi, err := h.IMSI()
	if err != nil {
		return err
	}
	if err := requestPDN(tw, imsi, 1, settings.APN); err != nil {
		return err
	}
	if settings.IMSAPN == "" {
		return nil
	}
	if settings.IMS == "" {
		return errors.New("carrier bundle has no IMS setting")
	}
	return requestPDN(tw, imsi, 2, settings.IMSAPN)
}

func requestPDN(tw Visited, imsi string, pti byte, apn string) error {
	pdu, err := nas.PDNConnectivityRequest(pti, apn)
	if err != nil {
		return err
	}
	return tw.RequestPDN(imsi, pdu)
}

// Session opens the GTP-U tunnel for one requested access point and accepts
// the default bearer the tower activates.
func (h *Handset) Session(ctx context.Context, tw Visited, apn string, conn net.Conn) (net.IP, error) {
	imsi, err := h.IMSI()
	if err != nil {
		return nil, err
	}
	ip, pdu, err := tw.OpenUserPlane(ctx, conn, imsi, apn)
	if err != nil {
		return nil, err
	}
	if err := h.acceptBearer(tw, imsi, apn, ip, pdu); err != nil {
		tw.CloseSession(imsi, apn)
		return nil, err
	}
	return append(net.IP(nil), ip...), nil
}

// Sessions opens the default tunnel and, when the bundle configured IMS, the
// IMS tunnel.
func (h *Handset) Sessions(ctx context.Context, tw Visited, internet, ims net.Conn) error {
	if h.apn == "" {
		return errors.New("handset has no access point")
	}
	if _, err := h.Session(ctx, tw, h.apn, internet); err != nil {
		return err
	}
	if h.imsAPN == "" {
		if ims != nil {
			return errors.New("handset has no IMS access point")
		}
		return nil
	}
	if ims == nil {
		return errors.New("IMS tunnel is required")
	}
	_, err := h.Session(ctx, tw, h.imsAPN, ims)
	return err
}

// Bearer returns the default bearer activated for apn.
func (h *Handset) Bearer(apn string) (Bearer, bool) {
	b, ok := h.bearers[apn]
	if !ok {
		return Bearer{}, false
	}
	b.Addr = append(net.IP(nil), b.Addr...)
	return b, true
}

func (h *Handset) acceptBearer(tw Visited, imsi, apn string, ip net.IP, pdu []byte) error {
	got, err := nas.ParseActivateDefaultBearer(pdu)
	if err != nil {
		return err
	}
	if got.APN != apn || got.QCI == 0 || !got.Addr.Equal(ip) {
		return errors.New("default bearer does not match the access point")
	}
	accept, err := nas.ActivateDefaultBearerAccept(got.BearerID, got.PTI)
	if err != nil {
		return err
	}
	if err := tw.ConfirmBearer(imsi, apn, accept); err != nil {
		return err
	}
	if h.bearers == nil {
		h.bearers = map[string]Bearer{}
	}
	h.bearers[apn] = Bearer{ID: got.BearerID, APN: got.APN, QCI: got.QCI, Addr: append(net.IP(nil), got.Addr...)}
	return nil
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
func (h *Handset) Send(ctx context.Context, tw Visited, dst net.IP, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	imsi, err := h.IMSI()
	if err != nil {
		return err
	}
	return tw.SendUser(imsi, dst, payload)
}

// Receive returns the next payload the gateway sent on the apn tunnel.
func (h *Handset) Receive(ctx context.Context, tw Visited, apn string) ([]byte, error) {
	imsi, err := h.IMSI()
	if err != nil {
		return nil, err
	}
	return tw.ReceiveUser(ctx, imsi, apn)
}
