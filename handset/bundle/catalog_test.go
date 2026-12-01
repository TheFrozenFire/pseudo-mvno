package bundle_test

import (
	"errors"
	"testing"

	"github.com/TheFrozenFire/pseudo-mvno/handset/bundle"
)

func TestPlatformsKeepSeparateRadioProfiles(t *testing.T) {
	gid := []byte{0x22, 0x73}
	handsetOS := bundle.NewCatalog(bundle.Radio{
		Selectors: []bundle.Selector{
			{MCCMNC: "00101", GID1: gid},
			{MCCMNC: "26202", GID1: append([]byte(nil), gid...)},
		},
		APN: "internet", IMSAPN: "ims", IMS: "ims.mvno.test",
		MMS: "http://mms.mvno.test:10021", EntitlementServer: "entitlement.handset.mvno.test",
		EPDG: "epdg.handset.mvno.test",
	})
	radioOS := bundle.NewCatalog(bundle.Radio{
		Selectors: []bundle.Selector{
			{MCCMNC: "00101", GID1: append([]byte(nil), gid...)},
			{MCCMNC: "00101", SPN: "MVNO"},
			{MCCMNC: "00101", IMSIPrefix: "001010"},
		},
		APN: "internet", IMSAPN: "ims", IMS: "ims.mvno.test",
		MMS: "http://mms.mvno.test:10021", EntitlementServer: "entitlement.radio.mvno.test",
		EPDG: "epdg.radio.mvno.test",
	})
	gid[0] = 0

	home := testProfile(eid, iccid, imsi)
	home.Operator.GID1 = []byte{0x22, 0x73}
	byHandset, err := handsetOS.Select(home)
	if err != nil {
		t.Fatal(err)
	}
	byRadio, err := radioOS.Select(home)
	if err != nil {
		t.Fatal(err)
	}
	if byHandset.APN != "internet" || byRadio.APN != "internet" {
		t.Fatalf("access points %q %q", byHandset.APN, byRadio.APN)
	}
	if byHandset.EPDG != "epdg.handset.mvno.test" || byRadio.EPDG != "epdg.radio.mvno.test" {
		t.Fatalf("ePDG %q %q", byHandset.EPDG, byRadio.EPDG)
	}
	if byHandset.EntitlementServer == byRadio.EntitlementServer {
		t.Fatal("platforms share an entitlement server")
	}

	roaming := testProfile(eid, iccid, imsi)
	roaming.Operator = bundle.Operator{MCCMNC: "26202", GID1: []byte{0x22, 0x73}}
	if _, err := handsetOS.Select(roaming); err != nil {
		t.Fatal(err)
	}
	if _, err := radioOS.Select(roaming); !errors.Is(err, bundle.ErrDoesNotApply) {
		t.Fatalf("other platform select: %v", err)
	}

	named := testProfile(eid, iccid, "001019000000001")
	named.Operator.GID1 = nil
	if _, err := handsetOS.Select(named); !errors.Is(err, bundle.ErrDoesNotApply) {
		t.Fatalf("handset platform select: %v", err)
	}
	got, err := radioOS.Select(named)
	if err != nil {
		t.Fatal(err)
	}
	if got.EPDG != "epdg.radio.mvno.test" {
		t.Fatalf("ePDG %q", got.EPDG)
	}

	prefixed := testProfile(eid, iccid, imsi)
	prefixed.Operator = bundle.Operator{MCCMNC: "00101"}
	if _, err := radioOS.Select(prefixed); err != nil {
		t.Fatal(err)
	}
	prefixed.IMSI = "001019000000001"
	if _, err := radioOS.Select(prefixed); !errors.Is(err, bundle.ErrDoesNotApply) {
		t.Fatalf("prefix select: %v", err)
	}
}

func TestRadioProfileSuppliesEndpointsAndDoesNotProvision(t *testing.T) {
	card := cardWithEnabledProfile(t)
	radio, err := bundle.NewCatalog(bundle.Radio{
		Selectors:         []bundle.Selector{{MCCMNC: "00101", SPN: "MVNO"}},
		APN:               apn,
		IMSAPN:            "ims",
		IMS:               "ims.mvno.test",
		MMS:               "http://mms.mvno.test:10021",
		EntitlementServer: "entitlement.mvno.test",
		EPDG:              "epdg.mvno.test",
	}).Select(testProfile(eid, iccid, imsi))
	if err != nil {
		t.Fatal(err)
	}
	b, err := radio.Bundle(bundle.Match{MCCMNC: "00101", SPN: "MVNO"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := b.Settings(card)
	if err != nil {
		t.Fatal(err)
	}
	if got.APN != apn || got.MMS != "http://mms.mvno.test:10021" || got.EPDG != "epdg.mvno.test" {
		t.Fatalf("settings %+v", got)
	}
	if got.EntitlementServer != "entitlement.mvno.test" {
		t.Fatalf("entitlement %q", got.EntitlementServer)
	}
	if _, err := b.RequestProvision(card); !errors.Is(err, bundle.ErrNoProvisioning) {
		t.Fatalf("provision: %v", err)
	}
}

func TestIMSIPrefixIsPartOfTheBundleMatch(t *testing.T) {
	card := cardWithEnabledProfile(t)
	b, err := bundle.New(
		bundle.Match{MCCMNC: "00101", IMSIPrefix: "001019"},
		apn, "", "", "entitlement.mvno.test", "", "",
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Settings(card); !errors.Is(err, bundle.ErrDoesNotApply) {
		t.Fatalf("Settings: %v", err)
	}
}
