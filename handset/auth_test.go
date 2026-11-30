package handset

import (
	"bytes"
	"testing"

	"github.com/TheFrozenFire/pseudo-mvno/aka"
	"github.com/TheFrozenFire/pseudo-mvno/handset/bundle"
	"github.com/TheFrozenFire/pseudo-mvno/nas"
)

func TestSeparationBitIsRejectedBeforeTheCard(t *testing.T) {
	card, err := bundle.NewEUICC("89049032000000000000000000000001")
	if err != nil {
		t.Fatal(err)
	}
	const iccid = "8900101200000000001"
	if err := card.Install(bundle.Profile{
		ICCID:    iccid,
		IMSI:     "001010000000001",
		BoundEID: card.EID(),
		Operator: bundle.Operator{MCCMNC: "00101"},
	}); err != nil {
		t.Fatal(err)
	}
	cred := bundle.Credential{
		K:   bytes.Repeat([]byte{0x11}, 16),
		OPc: bytes.Repeat([]byte{0x22}, 16),
	}
	if err := card.Personalize(iccid, cred); err != nil {
		t.Fatal(err)
	}
	if err := card.Enable(iccid); err != nil {
		t.Fatal(err)
	}
	sqn, err := aka.EncodeSQN(1, 0)
	if err != nil {
		t.Fatal(err)
	}
	rand := bytes.Repeat([]byte{0x33}, 16)
	out, err := aka.Compute(cred.K, cred.OPc, rand, sqn, []byte{0x00, 0x00})
	if err != nil {
		t.Fatal(err)
	}
	autn := make([]byte, 16)
	for i := 0; i < 6; i++ {
		autn[i] = sqn[i] ^ out.AK[i]
	}
	copy(autn[8:], out.MACA)
	pdu, err := nas.AuthenticationRequest(0, rand, autn)
	if err != nil {
		t.Fatal(err)
	}
	phone := &Handset{Card: card, serving: []byte{0x00, 0xf1, 0x10}}
	resp, err := phone.NAS(pdu)
	if err != nil {
		t.Fatal(err)
	}
	cause, auts, err := nas.ParseAuthenticationFailure(resp)
	if err != nil {
		t.Fatal(err)
	}
	if cause != nas.CauseNonEPSAuthenticationUnacceptable || auts != nil {
		t.Fatalf("cause %d AUTS %x", cause, auts)
	}
	if _, ok := phone.KASME(); ok {
		t.Fatal("handset derived KASME from a non-EPS challenge")
	}
}
