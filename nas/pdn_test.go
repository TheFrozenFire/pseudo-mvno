package nas

import (
	"bytes"
	"net"
	"testing"
)

func TestPDNConnectivityRequestNamesTheAccessPoint(t *testing.T) {
	pdu, err := PDNConnectivityRequest(1, "internet")
	if err != nil {
		t.Fatal(err)
	}
	want := append([]byte{0x02, 0x01, 0xd0, 0x11, 0x28, 0x09, 0x08}, []byte("internet")...)
	if !bytes.Equal(pdu, want) {
		t.Fatalf("request = %x", pdu)
	}
	got, err := ParsePDNConnectivityRequest(pdu)
	if err != nil {
		t.Fatal(err)
	}
	if got.PTI != 1 || got.APN != "internet" {
		t.Fatalf("request = %+v", got)
	}
}

func TestActivateDefaultBearerCarriesTheQCIAndAddress(t *testing.T) {
	addr := net.IPv4(10, 8, 0, 2)
	pdu, err := ActivateDefaultBearerRequest(5, 1, 9, "internet", addr)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0x52, 0x01, 0xc1, 0x01, 0x09, 0x09, 0x08}
	want = append(want, []byte("internet")...)
	want = append(want, 0x05, 0x01, 10, 8, 0, 2)
	if !bytes.Equal(pdu, want) {
		t.Fatalf("activate = %x", pdu)
	}
	got, err := ParseActivateDefaultBearer(pdu)
	if err != nil {
		t.Fatal(err)
	}
	if got.BearerID != 5 || got.PTI != 1 || got.QCI != 9 || got.APN != "internet" || !got.Addr.Equal(addr) {
		t.Fatalf("bearer = %+v", got)
	}
	accept, err := ActivateDefaultBearerAccept(got.BearerID, got.PTI)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(accept, []byte{0x52, 0x01, 0xc2}) {
		t.Fatalf("accept = %x", accept)
	}
	id, pti, err := ParseActivateDefaultBearerAccept(accept)
	if err != nil {
		t.Fatal(err)
	}
	if id != 5 || pti != 1 {
		t.Fatalf("accept id %d pti %d", id, pti)
	}
}
