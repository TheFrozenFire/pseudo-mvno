package bundle_test

import (
	"errors"
	"testing"

	"github.com/TheFrozenFire/pseudo-mvno/handset/bundle"
)

const (
	eid   = "89049032000000000000000000000001"
	other = "89049032000000000000000000000002"
	iccid = "8900101200000000001"
	imsi  = "001010000000001"
	apn   = "internet"
)

func cardWithEnabledProfile(t *testing.T) *bundle.EUICC {
	t.Helper()
	card, err := bundle.NewEUICC(eid)
	if err != nil {
		t.Fatalf("NewEUICC: %v", err)
	}
	if err := card.Install(testProfile(eid, iccid, imsi)); err != nil {
		t.Fatalf("Install: %v", err)
	}
	if err := card.Enable(iccid); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	return card
}

func testProfile(boundEID, profileICCID, profileIMSI string) bundle.Profile {
	return bundle.Profile{
		ICCID:    profileICCID,
		IMSI:     profileIMSI,
		BoundEID: boundEID,
		Operator: bundle.Operator{MCCMNC: "00101", SPN: "MVNO"},
	}
}

func testBundle(t *testing.T) bundle.Bundle {
	t.Helper()
	b, err := bundle.New(
		bundle.Match{MCCMNC: "00101", SPN: "MVNO"},
		apn,
		"ims",
		"ims.mvno.test",
		"entitlement.mvno.test",
		"smdp.mvno.test",
		"matching-1",
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return b
}

func TestEnabledProfileSuppliesTheIMSIAndTheBundleSuppliesTheAPN(t *testing.T) {
	card := cardWithEnabledProfile(t)
	got, err := testBundle(t).Settings(card)
	if err != nil {
		t.Fatalf("Settings: %v", err)
	}
	if got.IMSI != imsi || got.ICCID != iccid || got.APN != apn || got.IMSAPN != "ims" {
		t.Fatalf("settings = %+v", got)
	}
	if got.EntitlementServer != "entitlement.mvno.test" || got.IMS != "ims.mvno.test" {
		t.Fatalf("settings = %+v", got)
	}
}

func TestIMSAccessPointCannotBeTheDefault(t *testing.T) {
	_, err := bundle.New(
		bundle.Match{MCCMNC: "00101"},
		apn,
		apn,
		"ims.mvno.test",
		"entitlement.mvno.test",
		"",
		"",
	)
	if err == nil || err.Error() != "IMS access point and the default access point are the same" {
		t.Fatalf("New: %v", err)
	}
}

func TestBundleDoesNotApplyToAnotherOperator(t *testing.T) {
	card := cardWithEnabledProfile(t)
	otherOp, err := bundle.New(
		bundle.Match{MCCMNC: "00102"},
		apn,
		"",
		"",
		"entitlement.other.test",
		"",
		"",
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = otherOp.Settings(card)
	if !errors.Is(err, bundle.ErrDoesNotApply) {
		t.Fatalf("Settings error = %v, want does not apply", err)
	}
}

func TestDisabledProfileHasNoHandsetSettings(t *testing.T) {
	card := cardWithEnabledProfile(t)
	if err := card.Disable(iccid); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	_, err := testBundle(t).Settings(card)
	if !errors.Is(err, bundle.ErrNoEnabledProfile) {
		t.Fatalf("Settings error = %v, want no enabled profile", err)
	}
}

func TestProfileBoundToAnotherCardIsRefused(t *testing.T) {
	card, err := bundle.NewEUICC(eid)
	if err != nil {
		t.Fatalf("NewEUICC: %v", err)
	}
	err = card.Install(testProfile(other, iccid, imsi))
	if !errors.Is(err, bundle.ErrWrongCard) {
		t.Fatalf("Install error = %v, want wrong card", err)
	}
}

func TestEnablingASecondProfilePresentsThatIMSI(t *testing.T) {
	card := cardWithEnabledProfile(t)
	const (
		secondICCID = "8900101200000000002"
		secondIMSI  = "001010000000002"
	)
	if err := card.Install(testProfile(eid, secondICCID, secondIMSI)); err != nil {
		t.Fatalf("Install: %v", err)
	}
	if err := card.Enable(secondICCID); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	got, err := testBundle(t).Settings(card)
	if err != nil {
		t.Fatalf("Settings: %v", err)
	}
	if got.IMSI != secondIMSI || got.ICCID != secondICCID {
		t.Fatalf("settings = %+v", got)
	}
}

func TestProvisionRequestNamesThisCardAndTheBundlesSMDP(t *testing.T) {
	card := cardWithEnabledProfile(t)
	got, err := testBundle(t).RequestProvision(card)
	if err != nil {
		t.Fatalf("RequestProvision: %v", err)
	}
	if got.EID != eid || got.SMDP != "smdp.mvno.test" || got.MatchingID != "matching-1" {
		t.Fatalf("request = %+v", got)
	}
}

func TestGIDMustMatchWhenTheBundleNamesOne(t *testing.T) {
	card := cardWithEnabledProfile(t)
	named, err := bundle.New(
		bundle.Match{MCCMNC: "00101", GID1: []byte{0x01}},
		apn,
		"",
		"",
		"entitlement.mvno.test",
		"",
		"",
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = named.Settings(card)
	if !errors.Is(err, bundle.ErrDoesNotApply) {
		t.Fatalf("Settings error = %v, want does not apply", err)
	}
}

func TestDeletingTheEnabledProfileLeavesNoIMSI(t *testing.T) {
	card := cardWithEnabledProfile(t)
	if err := card.Delete(iccid); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	_, err := testBundle(t).Settings(card)
	if !errors.Is(err, bundle.ErrNoEnabledProfile) {
		t.Fatalf("Settings error = %v, want no enabled profile", err)
	}
}

func TestBundleWithoutAnSMDPRefusesADownloadRequest(t *testing.T) {
	card := cardWithEnabledProfile(t)
	configOnly, err := bundle.New(bundle.Match{MCCMNC: "00101"}, apn, "", "", "entitlement.mvno.test", "", "")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = configOnly.RequestProvision(card)
	if !errors.Is(err, bundle.ErrNoProvisioning) {
		t.Fatalf("RequestProvision error = %v, want no provisioning", err)
	}
	if _, err := configOnly.Settings(card); err != nil {
		t.Fatalf("Settings: %v", err)
	}
}
