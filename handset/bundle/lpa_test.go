package bundle_test

import (
	"bytes"
	"errors"
	"net"
	"reflect"
	"testing"

	"github.com/TheFrozenFire/pseudo-mvno/handset/bundle"
	"github.com/TheFrozenFire/pseudo-mvno/link"
	"github.com/TheFrozenFire/pseudo-mvno/smdp"
)

func TestActivationCodeNamesTheSMDPAndTheMatchingID(t *testing.T) {
	got, err := bundle.ParseActivationCode("LPA:1$smdp.mvno.test$match-1")
	if err != nil {
		t.Fatal(err)
	}
	if got.String() != "LPA:1$smdp.mvno.test$match-1" {
		t.Fatalf("code %q", got)
	}
	for _, bad := range []string{"", "LPA:1$$match-1", "LPA:1$smdp.mvno.test$", "LPA:2$smdp.mvno.test$match-1", "smdp.mvno.test$match-1"} {
		if _, err := bundle.ParseActivationCode(bad); !errors.Is(err, bundle.ErrActivationCode) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
}

func TestDownloadRefusesAnEnabledProfileBeforeCallingTheSMDP(t *testing.T) {
	card := cardWithEnabledProfile(t)
	lpa, server := attachServer(t, card, nil, downloadOrder(eid, "8900101200000000002", "001010000000002", nil))
	if _, err := lpa.Download(code(), true); !errors.Is(err, bundle.ErrActiveProfile) {
		t.Fatalf("download: %v", err)
	}
	if server.Sessions() != 0 {
		t.Fatalf("SM-DP+ sessions %d", server.Sessions())
	}
	if _, ok := card.Profile("8900101200000000002"); ok {
		t.Fatal("profile was installed")
	}
}

func TestSwitchAfterDownloadEnablesTheProfileAndPlantsTheKey(t *testing.T) {
	card, err := bundle.NewEUICC(eid)
	if err != nil {
		t.Fatal(err)
	}
	lpa, server := attachServer(t, card, nil, downloadOrder(eid, "8900101200000000002", "001010000000002", nil))
	out, err := lpa.Download(code(), true)
	if err != nil {
		t.Fatal(err)
	}
	if out.ICCID != "8900101200000000002" || !out.Enabled || out.Ambiguous {
		t.Fatalf("outcome %+v", out)
	}
	if fields := reflect.TypeOf(out).NumField(); fields != 3 {
		t.Fatalf("outcome has %d fields", fields)
	}
	enabled, ok := card.Enabled()
	if !ok || enabled.ICCID != out.ICCID || enabled.BoundEID != eid {
		t.Fatalf("enabled %+v", enabled)
	}
	resp, err := card.Authenticate(epsCommand(t, testCredential()))
	if err != nil {
		t.Fatal(err)
	}
	if resp[0] != 0xdb || resp[len(resp)-2] != 0x90 {
		t.Fatalf("authenticate %x", resp)
	}
	if err := card.Disable(out.ICCID); err != nil {
		t.Fatal(err)
	}
	if _, err := lpa.Download(code(), true); !errors.Is(err, smdp.ErrAlreadyDownloaded) {
		t.Fatalf("second download: %v", err)
	}
	if server.Sessions() != 2 {
		t.Fatalf("sessions %d", server.Sessions())
	}
}

func TestDownloadWithoutSwitchLeavesTheProfileDisabled(t *testing.T) {
	card, err := bundle.NewEUICC(eid)
	if err != nil {
		t.Fatal(err)
	}
	lpa, _ := attachServer(t, card, nil, downloadOrder(eid, "8900101200000000002", "001010000000002", nil))
	out, err := lpa.Download(code(), false)
	if err != nil {
		t.Fatal(err)
	}
	if out.Enabled || out.ICCID != "8900101200000000002" {
		t.Fatalf("outcome %+v", out)
	}
	if _, ok := card.Enabled(); ok {
		t.Fatal("a profile is enabled")
	}
	if _, ok := card.Profile(out.ICCID); !ok {
		t.Fatal("profile was not installed")
	}
}

func TestSMDPRejectionDoesNotInstall(t *testing.T) {
	cases := []struct {
		name    string
		order   smdp.Order
		code    bundle.ActivationCode
		want    error
		address string
		dials   bool
	}{
		{name: "matching ID", order: downloadOrder(eid, "8900101200000000002", imsi, nil), code: bundle.ActivationCode{SMDP: "smdp.mvno.test", MatchingID: "missing"}, want: bundle.ErrInvalidMatchingID, address: "smdp.mvno.test", dials: true},
		{name: "EID", order: downloadOrder(other, "8900101200000000002", imsi, nil), code: code(), want: bundle.ErrEIDMismatch, address: "smdp.mvno.test", dials: true},
		{name: "no profile", order: smdp.Order{MatchingID: "match-1", BoundEID: other}, code: code(), want: bundle.ErrNoProfile, address: "smdp.mvno.test", dials: true},
		{name: "unknown server", order: downloadOrder(eid, "8900101200000000002", imsi, nil), code: code(), want: bundle.ErrNoProfile, address: "other.mvno.test", dials: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fresh, err := bundle.NewEUICC(eid)
			if err != nil {
				t.Fatal(err)
			}
			lpa, server := attachAt(t, fresh, nil, tc.order, tc.address)
			if _, err := lpa.Download(tc.code, true); !errors.Is(err, tc.want) {
				t.Fatalf("download: %v", err)
			}
			if len(fresh.ICCIDs()) != 0 {
				t.Fatalf("installed %v", fresh.ICCIDs())
			}
			wantSessions := 0
			if tc.dials {
				wantSessions = 1
			}
			if server.Sessions() != wantSessions {
				t.Fatalf("sessions %d", server.Sessions())
			}
		})
	}
}

func TestMissingOrPoweredOffCardAbortsDownload(t *testing.T) {
	if _, err := bundle.NewPlatform(nil, nil).Download(code(), true); !errors.Is(err, bundle.ErrNoCard) {
		t.Fatalf("missing card: %v", err)
	}
	card, err := bundle.NewEUICC(eid)
	if err != nil {
		t.Fatal(err)
	}
	lpa, server := attachServer(t, card, nil, downloadOrder(eid, "8900101200000000002", imsi, nil))
	lpa.SetOff(true)
	if _, err := lpa.Download(code(), true); !errors.Is(err, bundle.ErrCardOff) {
		t.Fatalf("off: %v", err)
	}
	if len(card.ICCIDs()) != 0 {
		t.Fatal("profile was installed")
	}
	if server.Sessions() != 0 {
		t.Fatalf("sessions %d", server.Sessions())
	}
}

func TestBlankActivationCodeDoesNotContactTheSMDP(t *testing.T) {
	card, err := bundle.NewEUICC(eid)
	if err != nil {
		t.Fatal(err)
	}
	lpa, server := attachServer(t, card, nil, downloadOrder(eid, "8900101200000000002", imsi, nil))
	if _, err := lpa.Download(bundle.ActivationCode{}, true); !errors.Is(err, bundle.ErrActivationCode) {
		t.Fatalf("download: %v", err)
	}
	if server.Sessions() != 0 {
		t.Fatalf("sessions %d", server.Sessions())
	}
}

func TestAnUnprovisionedCardIsRefusedByTheSMDP(t *testing.T) {
	card, err := bundle.NewEUICC(eid)
	if err != nil {
		t.Fatal(err)
	}
	dep, err := smdp.Deploy("smdp.mvno.test", downloadOrder(eid, "8900101200000000002", imsi, nil))
	if err != nil {
		t.Fatal(err)
	}
	lpa := bundle.NewPlatform(card, nil)
	lpa.SetDial(dialSMDP(dep.Server(), "smdp.mvno.test"))
	if _, err := lpa.Download(code(), true); !errors.Is(err, smdp.ErrNoIdentity) {
		t.Fatalf("download: %v", err)
	}
	if dep.Server().Sessions() != 1 {
		t.Fatalf("sessions %d", dep.Server().Sessions())
	}
	if len(card.ICCIDs()) != 0 {
		t.Fatal("profile was installed")
	}
}

func TestProvisionRefusesACertificateForADifferentEID(t *testing.T) {
	card, err := bundle.NewEUICC(eid)
	if err != nil {
		t.Fatal(err)
	}
	dep, err := smdp.Deploy("smdp.mvno.test", downloadOrder(eid, "8900101200000000002", imsi, nil))
	if err != nil {
		t.Fatal(err)
	}
	id, err := dep.Identity(other)
	if err != nil {
		t.Fatal(err)
	}
	if err := card.Provision(id); err == nil {
		t.Fatal("provisioned a certificate for a different EID")
	}
	good, err := dep.Identity(eid)
	if err != nil {
		t.Fatal(err)
	}
	if err := card.Provision(good); err != nil {
		t.Fatal(err)
	}
	if err := card.Provision(good); err == nil {
		t.Fatal("provisioned a second certificate")
	}
}

func TestTimeoutLeavesTheProfileOnTheCard(t *testing.T) {
	card, err := bundle.NewEUICC(eid)
	if err != nil {
		t.Fatal(err)
	}
	lpa, _ := attachServer(t, card, nil, downloadOrder(eid, "8900101200000000002", imsi, nil))
	lpa.SetSlow(true)
	if _, err := lpa.Download(code(), true); !errors.Is(err, bundle.ErrTimeout) {
		t.Fatalf("download: %v", err)
	}
	enabled, ok := card.Enabled()
	if !ok || enabled.ICCID != "8900101200000000002" {
		t.Fatalf("enabled %+v ok %v", enabled, ok)
	}
	resp, err := card.Authenticate(epsCommand(t, testCredential()))
	if err != nil || resp[0] != 0xdb {
		t.Fatalf("authenticate %x %v", resp, err)
	}
}

func TestDeleteRequiresTheProfilesAccessRule(t *testing.T) {
	cert := []byte{0x0a, 0x11}
	card, err := bundle.NewEUICC(eid)
	if err != nil {
		t.Fatal(err)
	}
	lpa, _ := attachServer(t, card, cert, downloadOrder(eid, "8900101200000000002", imsi, [][]byte{cert}))
	out, err := lpa.Download(code(), false)
	if err != nil {
		t.Fatal(err)
	}
	if lpa.CanManage(out.ICCID) != true || lpa.HasPrivilege() {
		t.Fatal("privilege follows the enabled profile, manageability follows the access rule")
	}
	otherPlatform := bundle.NewPlatform(card, []byte{0xff})
	if err := otherPlatform.Delete(out.ICCID); !errors.Is(err, bundle.ErrCannotManage) {
		t.Fatalf("delete: %v", err)
	}
	if _, ok := card.Profile(out.ICCID); !ok {
		t.Fatal("profile was deleted")
	}
	if err := lpa.Delete(out.ICCID); err != nil {
		t.Fatal(err)
	}
	if _, ok := card.Profile(out.ICCID); ok {
		t.Fatal("profile remains")
	}
}

func code() bundle.ActivationCode {
	return bundle.ActivationCode{SMDP: "smdp.mvno.test", MatchingID: "match-1"}
}

func attachServer(t *testing.T, card *bundle.EUICC, cert []byte, order smdp.Order) (*bundle.Platform, *smdp.Server) {
	t.Helper()
	return attachAt(t, card, cert, order, "smdp.mvno.test")
}

func attachAt(t *testing.T, card *bundle.EUICC, cert []byte, order smdp.Order, address string) (*bundle.Platform, *smdp.Server) {
	t.Helper()
	dep, err := smdp.Deploy("smdp.mvno.test", order)
	if err != nil {
		t.Fatal(err)
	}
	id, err := dep.Identity(card.EID())
	if err != nil {
		t.Fatal(err)
	}
	if err := card.Provision(id); err != nil {
		t.Fatal(err)
	}
	lpa := bundle.NewPlatform(card, cert)
	lpa.SetDial(dialSMDP(dep.Server(), address))
	return lpa, dep.Server()
}

func dialSMDP(server *smdp.Server, address string) func(string) (net.Conn, func() error, error) {
	return func(got string) (net.Conn, func() error, error) {
		if got != address {
			return nil, nil, bundle.ErrNoProfile
		}
		left, right := link.Pipe(link.Params{})
		errc := make(chan error, 1)
		go func() { errc <- server.ServeConn(right) }()
		return left, func() error { return <-errc }, nil
	}
}

func downloadOrder(bound, profileICCID, profileIMSI string, access [][]byte) smdp.Order {
	return smdp.Order{
		MatchingID: "match-1",
		ICCID:      profileICCID,
		IMSI:       profileIMSI,
		BoundEID:   bound,
		MCCMNC:     "00101",
		SPN:        "MVNO",
		Class:      string(bundle.ClassShared),
		Access:     access,
		K:          bytes.Repeat([]byte{0x11}, 16),
		OPc:        bytes.Repeat([]byte{0x22}, 16),
	}
}

func testCredential() bundle.Credential {
	return bundle.Credential{K: bytes.Repeat([]byte{0x11}, 16), OPc: bytes.Repeat([]byte{0x22}, 16)}
}
