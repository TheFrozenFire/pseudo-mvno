package handset

import (
	"bytes"
	"errors"
	"testing"

	"github.com/TheFrozenFire/pseudo-mvno/aka"
	"github.com/TheFrozenFire/pseudo-mvno/handset/app"
	"github.com/TheFrozenFire/pseudo-mvno/handset/bundle"
	"github.com/TheFrozenFire/pseudo-mvno/nas"
)

func TestModemIMSISurvivesAFailedAppletRead(t *testing.T) {
	const (
		eid   = "89049032000000000000000000000001"
		iccid = "8900101200000000001"
		imsi  = "001010000000001"
	)
	card, err := bundle.NewEUICC(eid)
	if err != nil {
		t.Fatal(err)
	}
	if err := card.Install(bundle.Profile{
		ICCID: iccid, IMSI: imsi, BoundEID: eid,
		Operator: bundle.Operator{MCCMNC: "00101"},
		Class:    bundle.ClassShared,
	}); err != nil {
		t.Fatal(err)
	}
	cred := bundle.Credential{K: bytes.Repeat([]byte{0x11}, 16), OPc: bytes.Repeat([]byte{0x22}, 16)}
	if err := card.Personalize(iccid, cred); err != nil {
		t.Fatal(err)
	}
	if err := card.Enable(iccid); err != nil {
		t.Fatal(err)
	}
	phone := &Handset{Card: card, serving: []byte{0x00, 0xf1, 0x10}}
	application, err := app.New("MVNO", app.StrategyDefault, bundle.NewPlatform(card, nil), card)
	if err != nil {
		t.Fatal(err)
	}
	card.HoldChannels(true)
	if _, err := application.ReadIMSI(bundle.ClassShared); !errors.Is(err, bundle.ErrNoChannel) {
		t.Fatalf("read: %v", err)
	}
	got, err := phone.IMSI()
	if err != nil || got != imsi {
		t.Fatalf("modem IMSI %q %v", got, err)
	}
	resp, err := phone.NAS(authRequest(t, cred))
	if err != nil {
		t.Fatal(err)
	}
	res, err := nas.ParseAuthenticationResponse(resp)
	if err != nil || len(res) == 0 {
		t.Fatalf("response %x %v", resp, err)
	}
}

func authRequest(t *testing.T, cred bundle.Credential) []byte {
	t.Helper()
	sqn, err := aka.EncodeSQN(1, 0)
	if err != nil {
		t.Fatal(err)
	}
	rand := bytes.Repeat([]byte{0x33}, 16)
	out, err := aka.Compute(cred.K, cred.OPc, rand, sqn, aka.EPSAMF)
	if err != nil {
		t.Fatal(err)
	}
	autn := make([]byte, 16)
	for i := 0; i < 6; i++ {
		autn[i] = sqn[i] ^ out.AK[i]
	}
	copy(autn[6:8], aka.EPSAMF)
	copy(autn[8:], out.MACA)
	pdu, err := nas.AuthenticationRequest(0, rand, autn)
	if err != nil {
		t.Fatal(err)
	}
	return pdu
}
