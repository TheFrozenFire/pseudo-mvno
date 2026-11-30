package nas

import (
	"bytes"
	"testing"
)

func TestAuthenticationRequestRoundTrip(t *testing.T) {
	rand := bytes.Repeat([]byte{0x11}, 16)
	autn := bytes.Repeat([]byte{0x22}, 16)
	pdu, err := AuthenticationRequest(0, rand, autn)
	if err != nil {
		t.Fatal(err)
	}
	if pdu[0] != 0x07 || pdu[1] != 0x52 || pdu[2] != 0x00 || pdu[19] != 16 {
		t.Fatalf("header %x", pdu[:20])
	}
	ksi, gotRAND, gotAUTN, err := ParseAuthenticationRequest(pdu)
	if err != nil {
		t.Fatal(err)
	}
	if ksi != 0 || !bytes.Equal(gotRAND, rand) || !bytes.Equal(gotAUTN, autn) {
		t.Fatalf("ksi %d RAND %x AUTN %x", ksi, gotRAND, gotAUTN)
	}
}

func TestAuthenticationResponseRoundTrip(t *testing.T) {
	res := bytes.Repeat([]byte{0x33}, 8)
	pdu, err := AuthenticationResponse(res)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pdu[:3], []byte{0x07, 0x53, 0x08}) {
		t.Fatalf("header %x", pdu)
	}
	got, err := ParseAuthenticationResponse(pdu)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, res) {
		t.Fatalf("RES %x", got)
	}
}

func TestSynchronisationFailureCarriesAUTS(t *testing.T) {
	auts := bytes.Repeat([]byte{0x44}, 14)
	pdu, err := AuthenticationFailure(CauseSynchFailure, auts)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pdu[:5], []byte{0x07, 0x5c, CauseSynchFailure, 0x30, 14}) {
		t.Fatalf("header %x", pdu)
	}
	cause, got, err := ParseAuthenticationFailure(pdu)
	if err != nil {
		t.Fatal(err)
	}
	if cause != CauseSynchFailure || !bytes.Equal(got, auts) {
		t.Fatalf("cause %d AUTS %x", cause, got)
	}
}

func TestMACFailureHasNoAUTS(t *testing.T) {
	pdu, err := AuthenticationFailure(CauseMACFailure, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pdu, []byte{0x07, 0x5c, CauseMACFailure}) {
		t.Fatalf("pdu %x", pdu)
	}
	cause, auts, err := ParseAuthenticationFailure(pdu)
	if err != nil {
		t.Fatal(err)
	}
	if cause != CauseMACFailure || auts != nil {
		t.Fatalf("cause %d AUTS %x", cause, auts)
	}
}
