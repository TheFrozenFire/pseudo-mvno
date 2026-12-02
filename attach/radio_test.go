package attach

import (
	"context"
	"testing"
	"time"

	"github.com/TheFrozenFire/pseudo-mvno/handset"
	"github.com/TheFrozenFire/pseudo-mvno/handset/app"
	"github.com/TheFrozenFire/pseudo-mvno/handset/bundle"
	"github.com/TheFrozenFire/pseudo-mvno/link"
)

func TestAttachUsesTheRadioProfileRatherThanTheAppConfig(t *testing.T) {
	cert := []byte{0x0a, 0x11}
	p := startPeers(t, testSubscriber(), link.Params{})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	phone := privilegedHandset(t, cert)
	profile, ok := phone.Card.Enabled()
	if !ok {
		t.Fatal("no enabled profile")
	}
	radio, err := bundle.NewCatalog(bundle.Radio{
		Selectors:         []bundle.Selector{{MCCMNC: "00101", SPN: "MVNO"}},
		APN:               "internet",
		IMSAPN:            "ims",
		IMS:               "ims.mvno.test",
		MMS:               "http://mms.mvno.test:10021",
		EntitlementServer: "entitlement.radio.mvno.test",
		EPDG:              "epdg.radio.mvno.test",
	}).Select(profile)
	if err != nil {
		t.Fatal(err)
	}
	phone.Bundle, err = radio.Bundle(bundle.Match{MCCMNC: "00101", SPN: "MVNO"})
	if err != nil {
		t.Fatal(err)
	}
	settings, err := phone.Bundle.Settings(phone.Card)
	if err != nil {
		t.Fatal(err)
	}
	if settings.APN != "internet" || settings.IMSAPN != "ims" || settings.EPDG != "epdg.radio.mvno.test" {
		t.Fatalf("radio settings %+v", settings)
	}
	phone.App, err = app.New("MVNO", app.StrategyIMSOff, bundle.NewPlatform(phone.Card, cert), phone.Card)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := phone.App.CarrierConfig("001", "01")
	if err != nil {
		t.Fatal(err)
	}
	other, err := phone.App.CarrierConfig("262", "02")
	if err != nil {
		t.Fatal(err)
	}
	if cfg != other || cfg.VoLTE || cfg.WiFiCalling || cfg.RCS || !cfg.Tethering {
		t.Fatalf("app config %+v", cfg)
	}
	if err := phone.Attach(ctx, p.tower); err != nil {
		t.Fatalf("Attach: %v", err)
	}
	if got := p.tower.Requested(imsi); len(got) != 2 || got[0] != "ims" || got[1] != "internet" {
		t.Fatalf("requested %v", got)
	}

	data := startPeers(t, testSubscriber(), link.Params{})
	dataPhone := privilegedHandset(t, cert)
	dataOnly, err := bundle.New(
		bundle.Match{MCCMNC: "00101", SPN: "MVNO"},
		"internet", "", "", "entitlement.radio.mvno.test", "", "",
	)
	if err != nil {
		t.Fatal(err)
	}
	dataPhone.Bundle = dataOnly
	dataPhone.App = phone.App
	if err := dataPhone.Attach(ctx, data.tower); err != nil {
		t.Fatalf("data-only attach: %v", err)
	}
	if got := data.tower.Requested(imsi); len(got) != 1 || got[0] != "internet" {
		t.Fatalf("data-only requested %v", got)
	}
}

func privilegedHandset(t *testing.T, cert []byte) *handset.Handset {
	t.Helper()
	card, err := bundle.NewEUICC(eid)
	if err != nil {
		t.Fatal(err)
	}
	err = card.Install(bundle.Profile{
		ICCID: iccid, IMSI: imsi, BoundEID: eid,
		Operator: bundle.Operator{MCCMNC: "00101", SPN: "MVNO"},
		Access:   [][]byte{cert},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := card.Personalize(iccid, testCredential()); err != nil {
		t.Fatal(err)
	}
	if err := card.Enable(iccid); err != nil {
		t.Fatal(err)
	}
	return &handset.Handset{Card: card}
}
