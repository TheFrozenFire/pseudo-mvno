package app_test

import (
	"bytes"
	"errors"
	"net"
	"testing"

	"github.com/TheFrozenFire/pseudo-mvno/aka"
	"github.com/TheFrozenFire/pseudo-mvno/handset/app"
	"github.com/TheFrozenFire/pseudo-mvno/handset/bundle"
	"github.com/TheFrozenFire/pseudo-mvno/link"
	"github.com/TheFrozenFire/pseudo-mvno/smdp"
)

func TestAppConfirmsAPrivilegedDownloadWithoutSeeingTheKey(t *testing.T) {
	card, lpa := readyCard(t, []byte{0x0a, 0x11})
	application := newApp(t, app.StrategyIMSOff, lpa, card)
	got, err := application.Download("LPA:1$smdp.mvno.test$match-1", true, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if got.ICCID != downloaded || !got.Enabled || !application.Recorded(downloaded) {
		t.Fatalf("installation %+v", got)
	}
	resp, err := card.Authenticate(authenticate(t))
	if err != nil || resp[0] != 0xdb || resp[len(resp)-2] != 0x90 {
		t.Fatalf("authenticate %x %v", resp, err)
	}
	if _, err := application.Download("LPA:1$smdp.mvno.test$other", true, "", false); !errors.Is(err, bundle.ErrActiveProfile) {
		t.Fatalf("second download: %v", err)
	}
}

func TestDisabledDownloadIsInstalledAndNotConfirmed(t *testing.T) {
	card, lpa := readyCard(t, []byte{0x0a, 0x11})
	application := newApp(t, app.StrategyDefault, lpa, card)
	if _, err := application.Download("LPA:1$smdp.mvno.test$match-1", false, downloaded, false); !errors.Is(err, app.ErrNotConfirmed) {
		t.Fatalf("download: %v", err)
	}
	if application.Recorded(downloaded) {
		t.Fatal("unprivileged download was recorded")
	}
	profile, ok := card.Profile(downloaded)
	if !ok || profile.IMSI != "001010000000002" {
		t.Fatalf("profile %+v", profile)
	}
	if _, enabled := card.Enabled(); enabled {
		t.Fatal("profile was enabled")
	}
	if err := card.Enable(downloaded); err != nil {
		t.Fatal(err)
	}
	resp, err := card.Authenticate(authenticate(t))
	if err != nil || resp[0] != 0xdb {
		t.Fatalf("authenticate %x %v", resp, err)
	}
}

func TestAppRecordDisagreesWithTheCardAfterATimeout(t *testing.T) {
	card, lpa := readyCard(t, []byte{0x0a, 0x11})
	lpa.SetSlow(true)
	application := newApp(t, app.StrategyDefault, lpa, card)
	if _, err := application.Download("LPA:1$smdp.mvno.test$match-1", true, "", false); !errors.Is(err, bundle.ErrTimeout) {
		t.Fatalf("download: %v", err)
	}
	if application.Recorded(downloaded) {
		t.Fatal("timeout was recorded")
	}
	enabled, ok := card.Enabled()
	if !ok || enabled.ICCID != downloaded {
		t.Fatalf("card %+v", enabled)
	}
}

func TestAmbiguousResultUsesInventoryAndPrivilege(t *testing.T) {
	cert := []byte{0x0a, 0x11}
	card, lpa := readyCard(t, cert)
	lpa.SetAmbiguous(true)
	application := newApp(t, app.StrategyIMSOff, lpa, card)
	if _, err := application.Download("LPA:1$smdp.mvno.test$match-1", true, "8900101200000000099", true); !errors.Is(err, app.ErrNotConfirmed) {
		t.Fatalf("absent repeat: %v", err)
	}
	if application.Recorded(downloaded) {
		t.Fatal("absent target was recorded")
	}

	bare, platform := readyCard(t, nil)
	platform.SetAmbiguous(true)
	unprivileged := newApp(t, app.StrategyIMSOff, platform, bare)
	if _, err := unprivileged.Download("LPA:1$smdp.mvno.test$match-1", true, downloaded, false); !errors.Is(err, app.ErrNotConfirmed) {
		t.Fatalf("without privilege: %v", err)
	}

	again, privileged := readyCard(t, cert)
	privileged.SetAmbiguous(true)
	application = newApp(t, app.StrategyIMSOff, privileged, again)
	got, err := application.Download("LPA:1$smdp.mvno.test$match-1", true, "", false)
	if err != nil || got.ICCID != downloaded || !application.Recorded(downloaded) {
		t.Fatalf("first download %+v %v", got, err)
	}
	one, err := application.CarrierConfig("311", "588")
	if err != nil {
		t.Fatal(err)
	}
	two, err := application.CarrierConfig("001", "01")
	if err != nil {
		t.Fatal(err)
	}
	if one != two || one.VoLTE || one.WiFiCalling || one.Video || one.RCS || one.MMS || !one.Tethering {
		t.Fatalf("config %+v %+v", one, two)
	}
}

func TestAppDeletesOnlyAManageableSubscription(t *testing.T) {
	card, lpa := readyCard(t, []byte{0x0a, 0x11})
	application := newApp(t, app.StrategyDefault, lpa, card)
	if _, err := application.Download("LPA:1$smdp.mvno.test$match-1", true, downloaded, false); err != nil {
		t.Fatal(err)
	}
	if err := application.Delete(downloaded); err != nil {
		t.Fatal(err)
	}
	if _, ok := card.Profile(downloaded); ok || application.Recorded(downloaded) {
		t.Fatal("subscription remains")
	}

	card, lpa = readyCard(t, nil)
	application = newApp(t, app.StrategyDefault, lpa, card)
	if _, err := lpa.Download(bundle.ActivationCode{SMDP: "smdp.mvno.test", MatchingID: "match-1"}, false); err != nil {
		t.Fatal(err)
	}
	if err := application.Delete(downloaded); !errors.Is(err, bundle.ErrCannotManage) {
		t.Fatalf("delete: %v", err)
	}
	if _, ok := card.Profile(downloaded); !ok {
		t.Fatal("profile was deleted")
	}
}

func TestAppReadsTheAppletWhileTheModemIMSIRemains(t *testing.T) {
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
	if err := card.Enable(iccid); err != nil {
		t.Fatal(err)
	}
	application := newApp(t, app.StrategyDefault, bundle.NewPlatform(card, nil), card)
	got, err := application.ReadIMSI(bundle.ClassShared)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte{0x08, 0x09, 0x10, 0x10, 0x00, 0x00, 0x00, 0x00, 0x10}) {
		t.Fatalf("IMSI file %x", got)
	}
	if _, err := application.ReadIMSI(bundle.ClassDirect); !errors.Is(err, bundle.ErrNoApplet) {
		t.Fatalf("wrong applet: %v", err)
	}
	card.HoldChannels(true)
	if _, err := application.ReadIMSI(bundle.ClassShared); err == nil {
		t.Fatal("channel opened")
	}
	enabled, ok := card.Enabled()
	if !ok || enabled.IMSI != imsi {
		t.Fatalf("modem profile %+v", enabled)
	}
}

const (
	eid        = "89049032000000000000000000000001"
	iccid      = "8900101200000000001"
	downloaded = "8900101200000000002"
	imsi       = "001010000000001"
)

func readyCard(t *testing.T, cert []byte) (*bundle.EUICC, *bundle.Platform) {
	t.Helper()
	card, err := bundle.NewEUICC(eid)
	if err != nil {
		t.Fatal(err)
	}
	var access [][]byte
	if cert != nil {
		access = [][]byte{cert}
	}
	dep, err := smdp.Deploy("smdp.mvno.test", smdp.Order{
		MatchingID: "match-1",
		ICCID:      downloaded,
		IMSI:       "001010000000002",
		BoundEID:   eid,
		MCCMNC:     "00101",
		SPN:        "MVNO",
		Class:      string(bundle.ClassShared),
		Access:     access,
		K:          bytes.Repeat([]byte{0x11}, 16),
		OPc:        bytes.Repeat([]byte{0x22}, 16),
	})
	if err != nil {
		t.Fatal(err)
	}
	id, err := dep.Identity(eid)
	if err != nil {
		t.Fatal(err)
	}
	if err := card.Provision(id); err != nil {
		t.Fatal(err)
	}
	lpa := bundle.NewPlatform(card, cert)
	server := dep.Server()
	lpa.SetDial(func(address string) (net.Conn, func() error, error) {
		if address != "smdp.mvno.test" {
			return nil, nil, bundle.ErrNoProfile
		}
		left, right := link.Pipe(link.Params{})
		errc := make(chan error, 1)
		go func() { errc <- server.ServeConn(right) }()
		return left, func() error { return <-errc }, nil
	})
	return card, lpa
}

func authenticate(t *testing.T) []byte {
	t.Helper()
	cred := bundle.Credential{K: bytes.Repeat([]byte{0x11}, 16), OPc: bytes.Repeat([]byte{0x22}, 16)}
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
