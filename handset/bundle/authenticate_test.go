package bundle

import (
	"bytes"
	"testing"

	"github.com/TheFrozenFire/pseudo-mvno/aka"
)

func TestAuthenticateReturnsRESAndAReplayReturnsAUTS(t *testing.T) {
	card, err := NewEUICC("89049032000000000000000000000001")
	if err != nil {
		t.Fatal(err)
	}
	const iccid = "8900101200000000001"
	if err := card.Install(Profile{
		ICCID:    iccid,
		IMSI:     "001010000000001",
		BoundEID: card.EID(),
		Operator: Operator{MCCMNC: "00101"},
	}); err != nil {
		t.Fatal(err)
	}
	cred := Credential{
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

	resp, err := card.Authenticate(command(rand, autn))
	if err != nil {
		t.Fatal(err)
	}
	if resp[0] != 0xdb || !bytes.Equal(resp[2:10], out.RES) || resp[len(resp)-2] != 0x90 {
		t.Fatalf("response %x", resp)
	}
	again, err := card.Authenticate(command(rand, autn))
	if err != nil {
		t.Fatal(err)
	}
	if again[0] != 0xdc || again[1] != 14 || again[len(again)-2] != 0x90 {
		t.Fatalf("replay %x", again)
	}
}

func command(rand, autn []byte) []byte {
	apdu := []byte{0x00, 0x88, 0x00, 0x81, 34, 16}
	apdu = append(apdu, rand...)
	apdu = append(apdu, 16)
	apdu = append(apdu, autn...)
	return append(apdu, 0x00)
}
