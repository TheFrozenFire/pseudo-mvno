package bundle_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/TheFrozenFire/pseudo-mvno/aka"
	"github.com/TheFrozenFire/pseudo-mvno/handset/bundle"
)

func TestIMSIFileIsTheEnabledProfilesIdentity(t *testing.T) {
	got, err := bundle.IMSIFile("001010000000001")
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0x08, 0x09, 0x10, 0x10, 0x00, 0x00, 0x00, 0x00, 0x10}
	if !bytes.Equal(got, want) {
		t.Fatalf("IMSI file %x", got)
	}
	got, err = bundle.IMSIFile("234101234567890")
	if err != nil {
		t.Fatal(err)
	}
	want = []byte{0x08, 0x29, 0x43, 0x01, 0x21, 0x43, 0x65, 0x87, 0x09}
	if !bytes.Equal(got, want) {
		t.Fatalf("IMSI file %x", got)
	}
	got, err = bundle.IMSIFile("00101000000000")
	if err != nil {
		t.Fatal(err)
	}
	want = []byte{0x08, 0x01, 0x10, 0x10, 0x00, 0x00, 0x00, 0x00, 0xF0}
	if !bytes.Equal(got, want) {
		t.Fatalf("IMSI file %x", got)
	}
}

func TestProfileClassSelectsTheApplet(t *testing.T) {
	shared, err := bundle.AppletFor(bundle.ClassShared)
	if err != nil {
		t.Fatal(err)
	}
	if shared.INS != 0x01 || shared.P1 != 0x6F || shared.P2 != 0x07 || shared.Le != 0 {
		t.Fatalf("shared applet %+v", shared)
	}
	if !bytes.Equal(shared.AID, []byte{0xA0, 0x00, 0x00, 0x00, 0x22, 0x73, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}) {
		t.Fatalf("shared AID %x", shared.AID)
	}
	for _, class := range []bundle.Class{bundle.ClassSharedB, bundle.ClassSharedC} {
		got, err := bundle.AppletFor(class)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.AID, shared.AID) || got.INS != shared.INS || got.Le != shared.Le {
			t.Fatalf("%s applet %+v", class, got)
		}
	}
	direct, err := bundle.AppletFor(bundle.ClassDirect)
	if err != nil {
		t.Fatal(err)
	}
	if direct.INS != 0x20 || direct.P1 != 0 || direct.P2 != 0 || direct.Le != 9 {
		t.Fatalf("direct applet %+v", direct)
	}
	if !bytes.Equal(direct.AID, []byte{0xF0, 0x00, 0x00, 0x50, 0x54, 0x00, 0x00}) {
		t.Fatalf("direct AID %x", direct.AID)
	}
	if _, err := bundle.AppletFor("other"); err == nil {
		t.Fatal("unknown class returned an applet")
	}
}

func TestLogicalChannelReturnsTheIMSIFileAndCloses(t *testing.T) {
	card := cardWithClass(t, bundle.ClassShared)
	applet, err := bundle.AppletFor(bundle.ClassShared)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := card.OpenLogicalChannel(applet.AID)
	if err != nil {
		t.Fatal(err)
	}
	body, sw, err := card.Transmit(ch, 0x80, applet.INS, applet.P1, applet.P2, applet.Le)
	if err != nil {
		t.Fatal(err)
	}
	if sw != 0x9000 || !bytes.Equal(body, []byte{0x08, 0x09, 0x10, 0x10, 0x00, 0x00, 0x00, 0x00, 0x10}) {
		t.Fatalf("response %x sw %04x", body, sw)
	}
	if err := card.CloseLogicalChannel(ch); err != nil {
		t.Fatal(err)
	}
	if _, _, err := card.Transmit(ch, 0x80, applet.INS, applet.P1, applet.P2, applet.Le); !errors.Is(err, bundle.ErrNoChannel) {
		t.Fatalf("transmit after close: %v", err)
	}
	_, sw, err = func() ([]byte, uint16, error) {
		ch, err := card.OpenLogicalChannel(applet.AID)
		if err != nil {
			t.Fatal(err)
		}
		defer card.CloseLogicalChannel(ch)
		return card.Transmit(ch, 0x80, 0x00, applet.P1, applet.P2, applet.Le)
	}()
	if err != nil || sw != 0x6D00 {
		t.Fatalf("wrong instruction sw %04x err %v", sw, err)
	}
}

func TestDirectAppletAsksForNineBytes(t *testing.T) {
	card := cardWithClass(t, bundle.ClassDirect)
	applet, err := bundle.AppletFor(bundle.ClassDirect)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := card.OpenLogicalChannel(applet.AID)
	if err != nil {
		t.Fatal(err)
	}
	defer card.CloseLogicalChannel(ch)
	body, sw, err := card.Transmit(ch, 0x80, applet.INS, applet.P1, applet.P2, applet.Le)
	if err != nil || sw != 0x9000 || len(body) != 9 {
		t.Fatalf("response %x sw %04x err %v", body, sw, err)
	}
	shared, err := bundle.AppletFor(bundle.ClassShared)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := card.OpenLogicalChannel(shared.AID); !errors.Is(err, bundle.ErrNoApplet) {
		t.Fatalf("other applet: %v", err)
	}
}

func TestHeldChannelDoesNotStopAuthentication(t *testing.T) {
	card := cardWithClass(t, bundle.ClassShared)
	cred := bundle.Credential{K: bytes.Repeat([]byte{0x11}, 16), OPc: bytes.Repeat([]byte{0x22}, 16)}
	if err := card.Personalize(iccid, cred); err != nil {
		t.Fatal(err)
	}
	card.HoldChannels(true)
	if _, err := card.OpenLogicalChannel([]byte{0xA0}); !errors.Is(err, bundle.ErrNoChannel) {
		t.Fatalf("open: %v", err)
	}
	resp, err := card.Authenticate(epsCommand(t, cred))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp) < 2 || resp[0] != 0xdb || resp[len(resp)-2] != 0x90 {
		t.Fatalf("authenticate %x", resp)
	}
}

func cardWithClass(t *testing.T, class bundle.Class) *bundle.EUICC {
	t.Helper()
	card, err := bundle.NewEUICC(eid)
	if err != nil {
		t.Fatal(err)
	}
	profile := testProfile(eid, iccid, imsi)
	profile.Class = class
	if err := card.Install(profile); err != nil {
		t.Fatal(err)
	}
	if err := card.Enable(iccid); err != nil {
		t.Fatal(err)
	}
	return card
}

func epsCommand(t *testing.T, cred bundle.Credential) []byte {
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
	apdu := []byte{0x00, 0x88, 0x00, 0x81, 34, 16}
	apdu = append(apdu, rand...)
	apdu = append(apdu, 16)
	apdu = append(apdu, autn...)
	return append(apdu, 0x00)
}
