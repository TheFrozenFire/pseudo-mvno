package bundle_test

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"github.com/TheFrozenFire/pseudo-mvno/handset/bundle"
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
	manager := bundle.NewManager(downloadOrder(eid, "8900101200000000002", "001010000000002", nil))
	lpa := platformFor(card, nil, manager)
	if _, err := lpa.Download(code(), true); !errors.Is(err, bundle.ErrActiveProfile) {
		t.Fatalf("download: %v", err)
	}
	if manager.Calls() != 0 {
		t.Fatalf("SM-DP+ calls %d", manager.Calls())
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
	manager := bundle.NewManager(downloadOrder(eid, "8900101200000000002", "001010000000002", nil))
	lpa := platformFor(card, nil, manager)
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
	if !ok || enabled.ICCID != out.ICCID {
		t.Fatalf("enabled %+v", enabled)
	}
	resp, err := card.Authenticate(epsCommand(t, testCredential()))
	if err != nil {
		t.Fatal(err)
	}
	if resp[0] != 0xdb || resp[len(resp)-2] != 0x90 {
		t.Fatalf("authenticate %x", resp)
	}
}

func TestDownloadWithoutSwitchLeavesTheProfileDisabled(t *testing.T) {
	card, err := bundle.NewEUICC(eid)
	if err != nil {
		t.Fatal(err)
	}
	lpa := platformFor(card, nil, bundle.NewManager(downloadOrder(eid, "8900101200000000002", "001010000000002", nil)))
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
		order   bundle.Order
		code    bundle.ActivationCode
		want    error
		address string
	}{
		{name: "matching ID", order: downloadOrder(eid, "8900101200000000002", imsi, nil), code: bundle.ActivationCode{SMDP: "smdp.mvno.test", MatchingID: "missing"}, want: bundle.ErrInvalidMatchingID, address: "smdp.mvno.test"},
		{name: "EID", order: downloadOrder(other, "8900101200000000002", imsi, nil), code: code(), want: bundle.ErrEIDMismatch, address: "smdp.mvno.test"},
		{name: "no profile", order: bundle.Order{MatchingID: "match-1"}, code: code(), want: bundle.ErrNoProfile, address: "smdp.mvno.test"},
		{name: "unknown server", order: downloadOrder(eid, "8900101200000000002", imsi, nil), code: code(), want: bundle.ErrNoProfile, address: "other.mvno.test"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fresh, err := bundle.NewEUICC(eid)
			if err != nil {
				t.Fatal(err)
			}
			lpa := bundle.NewPlatform(fresh, nil)
			lpa.AddManager(tc.address, bundle.NewManager(tc.order))
			if _, err := lpa.Download(tc.code, true); !errors.Is(err, tc.want) {
				t.Fatalf("download: %v", err)
			}
			if len(fresh.ICCIDs()) != 0 {
				t.Fatalf("installed %v", fresh.ICCIDs())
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
	lpa := platformFor(card, nil, bundle.NewManager(downloadOrder(eid, "8900101200000000002", imsi, nil)))
	lpa.SetOff(true)
	if _, err := lpa.Download(code(), true); !errors.Is(err, bundle.ErrCardOff) {
		t.Fatalf("off: %v", err)
	}
	if len(card.ICCIDs()) != 0 {
		t.Fatal("profile was installed")
	}
}

func TestTimeoutLeavesTheProfileOnTheCard(t *testing.T) {
	card, err := bundle.NewEUICC(eid)
	if err != nil {
		t.Fatal(err)
	}
	lpa := platformFor(card, nil, bundle.NewManager(downloadOrder(eid, "8900101200000000002", imsi, nil)))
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
	lpa := platformFor(card, cert, bundle.NewManager(downloadOrder(eid, "8900101200000000002", imsi, [][]byte{cert})))
	out, err := lpa.Download(code(), false)
	if err != nil {
		t.Fatal(err)
	}
	if lpa.CanManage(out.ICCID) != true || lpa.HasPrivilege() {
		t.Fatal("privilege follows the enabled profile, manageability follows the access rule")
	}
	other := bundle.NewPlatform(card, []byte{0xff})
	if err := other.Delete(out.ICCID); !errors.Is(err, bundle.ErrCannotManage) {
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

func platformFor(card *bundle.EUICC, cert []byte, manager *bundle.Manager) *bundle.Platform {
	lpa := bundle.NewPlatform(card, cert)
	lpa.AddManager("smdp.mvno.test", manager)
	return lpa
}

func downloadOrder(bound, profileICCID, profileIMSI string, access [][]byte) bundle.Order {
	return bundle.Order{
		MatchingID: "match-1",
		Profile: bundle.Profile{
			ICCID: profileICCID, IMSI: profileIMSI, BoundEID: bound,
			Operator: bundle.Operator{MCCMNC: "00101", SPN: "MVNO"},
			Class:    bundle.ClassShared,
			Access:   access,
		},
		Credential: testCredential(),
	}
}

func testCredential() bundle.Credential {
	return bundle.Credential{K: bytes.Repeat([]byte{0x11}, 16), OPc: bytes.Repeat([]byte{0x22}, 16)}
}
