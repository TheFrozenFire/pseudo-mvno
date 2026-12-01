package gtp

import (
	"bytes"
	"net"
	"testing"
)

func TestIMSIIsTBCD(t *testing.T) {
	got := encodeIMSI("001010000000001")
	want := []byte{0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0xF1}
	if !bytes.Equal(got, want) {
		t.Fatalf("IMSI = %x", got)
	}
	imsi, err := decodeIMSI(got)
	if err != nil {
		t.Fatal(err)
	}
	if imsi != "001010000000001" {
		t.Fatalf("IMSI = %q", imsi)
	}
}

func TestSessionRoundTrip(t *testing.T) {
	req := SessionRequest{
		IMSI:         "001010000000001",
		APN:          "internet",
		TEID:         1,
		Addr:         net.IPv4(127, 0, 0, 1),
		QoS:          BearerQoS{QCI: 9, Priority: 9, Vulnerable: true},
		UplinkKbps:   50_000,
		DownlinkKbps: 150_000,
	}
	msg, err := SessionRequestMessage(req, 1)
	if err != nil {
		t.Fatal(err)
	}
	back, err := readBack(msg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseSessionRequest(back)
	if err != nil {
		t.Fatal(err)
	}
	if got.IMSI != req.IMSI || got.APN != req.APN || got.TEID != req.TEID || !got.Addr.Equal(req.Addr) {
		t.Fatalf("request = %+v", got)
	}
	if got.QoS != req.QoS || got.UplinkKbps != req.UplinkKbps || got.DownlinkKbps != req.DownlinkKbps {
		t.Fatalf("qos = %+v uplink %d downlink %d", got.QoS, got.UplinkKbps, got.DownlinkKbps)
	}

	answer := SessionResponse{
		Cause: CauseAccepted,
		TEID:  7,
		Addr:  net.IPv4(10, 8, 0, 1),
		UE:    net.IPv4(10, 8, 0, 2),
	}
	msg, err = SessionResponseMessage(answer, req.TEID, 1)
	if err != nil {
		t.Fatal(err)
	}
	back, err = readBack(msg)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseSessionResponse(back)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Cause != CauseAccepted || parsed.TEID != 7 || !parsed.UE.Equal(answer.UE) || !parsed.Addr.Equal(answer.Addr) {
		t.Fatalf("response = %+v", parsed)
	}
	if back.TEID != req.TEID || back.Seq != 1 {
		t.Fatalf("header teid %d seq %d", back.TEID, back.Seq)
	}
}

func TestIPv4RoundTripAndTwoGTPUMessages(t *testing.T) {
	first, err := IPv4(net.IPv4(10, 8, 0, 2), net.IPv4(10, 8, 0, 1), []byte("one"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := IPv4(net.IPv4(10, 8, 0, 2), net.IPv4(10, 8, 0, 1), []byte("two"))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := Write(&buf, TPDU(7, first)); err != nil {
		t.Fatal(err)
	}
	if err := Write(&buf, TPDU(7, second)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"one", "two"} {
		msg, err := Read(&buf)
		if err != nil {
			t.Fatal(err)
		}
		if msg.Version != 1 || msg.Type != GPDU || msg.TEID != 7 {
			t.Fatalf("message = %+v", msg)
		}
		src, dst, payload, err := ParseIPv4(msg.Payload)
		if err != nil {
			t.Fatal(err)
		}
		if !src.Equal(net.IPv4(10, 8, 0, 2)) || !dst.Equal(net.IPv4(10, 8, 0, 1)) || string(payload) != want {
			t.Fatalf("src %s dst %s payload %q", src, dst, payload)
		}
	}
	bad := append([]byte(nil), first...)
	bad[12] ^= 0xff
	if _, _, _, err := ParseIPv4(bad); err == nil {
		t.Fatal("checksum was accepted")
	}
}

func readBack(msg Message) (Message, error) {
	b, err := msg.Marshal()
	if err != nil {
		return Message{}, err
	}
	return Read(bytes.NewReader(b))
}
