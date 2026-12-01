package app_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/TheFrozenFire/pseudo-mvno/handset/app"
	"github.com/TheFrozenFire/pseudo-mvno/handset/bundle"
)

func TestBlankActivationCodeDoesNotReachThePlatform(t *testing.T) {
	lpa := &fakeLPA{}
	card := &fakeCard{}
	application, err := app.New("MVNO", app.StrategyDefault, lpa, card)
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []string{"", "LPA:1$$match-1", "LPA:1$smdp.mvno.test$"} {
		if _, err := application.Download(code, true, "", false); !errors.Is(err, bundle.ErrActivationCode) {
			t.Fatalf("%q: %v", code, err)
		}
	}
	if lpa.downloads != 0 {
		t.Fatalf("platform calls %d", lpa.downloads)
	}
}

func TestSuccessRequiresPrivilegeAndTheTargetProfile(t *testing.T) {
	const iccid = "8900101200000000002"
	lpa := &fakeLPA{
		privilege: true,
		subs:      []bundle.Subscription{{ICCID: iccid, Enabled: true, Class: bundle.ClassShared}},
		outcome:   bundle.Outcome{Ambiguous: true},
	}
	application := newApp(t, app.StrategyIMSOff, lpa, &fakeCard{})

	got, err := application.Download("LPA:1$smdp.mvno.test$match-1", true, iccid, false)
	if err != nil {
		t.Fatal(err)
	}
	if got.ICCID != iccid || !got.Enabled || !application.Recorded(iccid) {
		t.Fatalf("installation %+v", got)
	}

	lpa.privilege = false
	lpa.outcome = bundle.Outcome{ICCID: iccid, Enabled: true}
	if _, err := application.Download("LPA:1$smdp.mvno.test$match-1", true, "", false); !errors.Is(err, app.ErrNotConfirmed) {
		t.Fatalf("without privilege: %v", err)
	}

	lpa.privilege = true
	lpa.subs = nil
	lpa.outcome = bundle.Outcome{Ambiguous: true}
	if _, err := application.Download("LPA:1$smdp.mvno.test$match-1", true, iccid, true); !errors.Is(err, app.ErrNotConfirmed) {
		t.Fatalf("absent repeat: %v", err)
	}
}

func TestFirstDownloadIsConfirmedWhenPrivilegeAppears(t *testing.T) {
	const iccid = "8900101200000000002"
	lpa := &fakeLPA{
		privilege: true,
		subs:      []bundle.Subscription{{ICCID: iccid, Enabled: true}},
		outcome:   bundle.Outcome{Ambiguous: true},
	}
	application := newApp(t, app.StrategyDefault, lpa, &fakeCard{})
	got, err := application.Download("LPA:1$smdp.mvno.test$match-1", true, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if got.ICCID != iccid || !application.Recorded(iccid) {
		t.Fatalf("installation %+v", got)
	}
	if _, err := application.Download("LPA:1$smdp.mvno.test$match-1", true, "", true); !errors.Is(err, app.ErrNotConfirmed) {
		t.Fatalf("repeat without a target: %v", err)
	}
}

func TestTimeoutIsNotRecorded(t *testing.T) {
	lpa := &fakeLPA{err: bundle.ErrTimeout, privilege: true, subs: []bundle.Subscription{{ICCID: iccid, Enabled: true}}}
	application := newApp(t, app.StrategyDefault, lpa, &fakeCard{})
	if _, err := application.Download("LPA:1$smdp.mvno.test$match-1", true, "", false); !errors.Is(err, bundle.ErrTimeout) {
		t.Fatalf("download: %v", err)
	}
	if application.Recorded(iccid) {
		t.Fatal("timeout was recorded")
	}
}

func TestDeleteIsRefusedWhenTheAppCannotManageTheSubscription(t *testing.T) {
	lpa := &fakeLPA{manage: map[string]bool{}}
	application := newApp(t, app.StrategyDefault, lpa, &fakeCard{})
	if err := application.Delete(iccid); !errors.Is(err, bundle.ErrCannotManage) {
		t.Fatalf("delete: %v", err)
	}
	if lpa.deletes != 0 {
		t.Fatalf("platform deletes %d", lpa.deletes)
	}
	lpa.manage[iccid] = true
	if err := application.Delete(iccid); err != nil {
		t.Fatal(err)
	}
	if lpa.deletes != 1 {
		t.Fatalf("platform deletes %d", lpa.deletes)
	}
}

func TestIMSIReadKeepsASuccessfulStatusAndClosesTheChannel(t *testing.T) {
	body := []byte{0x08, 0x09}
	card := &fakeCard{body: body}
	application := newApp(t, app.StrategyDefault, &fakeLPA{}, card)
	got, err := application.ReadIMSI(bundle.ClassShared)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) || card.opens != 1 || card.closes != 1 {
		t.Fatalf("body %x opens %d closes %d", got, card.opens, card.closes)
	}
	applet, err := bundle.AppletFor(bundle.ClassShared)
	if err != nil {
		t.Fatal(err)
	}
	if card.cla != 0x80 || card.ins != applet.INS || card.p1 != applet.P1 || card.p2 != applet.P2 || card.le != applet.Le {
		t.Fatalf("command %02x %02x %02x %02x le %d", card.cla, card.ins, card.p1, card.p2, card.le)
	}
	if !bytes.Equal(card.aid, applet.AID) {
		t.Fatalf("AID %x", card.aid)
	}

	card.sw = 0x6A82
	card.opens, card.closes = 0, 0
	if _, err := application.ReadIMSI(bundle.ClassShared); !errors.Is(err, app.ErrStatus) {
		t.Fatalf("status: %v", err)
	}
	if card.opens != 1 || card.closes != 1 {
		t.Fatalf("status was retried, opens %d closes %d", card.opens, card.closes)
	}

	card.sw = 0
	card.failOpen = 2
	card.opens, card.closes = 0, 0
	if _, err := application.ReadIMSI(bundle.ClassDirect); err != nil {
		t.Fatal(err)
	}
	if card.opens != 3 || card.closes != 1 {
		t.Fatalf("retries opens %d closes %d", card.opens, card.closes)
	}
	direct, err := bundle.AppletFor(bundle.ClassDirect)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(card.aid, direct.AID) || card.le != 9 {
		t.Fatalf("direct command AID %x le %d", card.aid, card.le)
	}

	card.failOpen = 3
	card.opens, card.closes = 0, 0
	if _, err := application.ReadIMSI(bundle.ClassShared); err == nil {
		t.Fatal("channel opened")
	}
	if card.opens != 3 || card.closes != 0 {
		t.Fatalf("failed opens %d closes %d", card.opens, card.closes)
	}
	if _, err := application.ReadIMSI("no such class"); err == nil || card.opens != 3 {
		t.Fatalf("unknown class reached the card, opens %d err %v", card.opens, err)
	}
}

func TestCarrierConfigIgnoresThePLMN(t *testing.T) {
	lpa := &fakeLPA{privilege: true}
	application := newApp(t, app.StrategyIMSOff, lpa, &fakeCard{})
	got, err := application.CarrierConfig("001", "01")
	if err != nil {
		t.Fatal(err)
	}
	other, err := application.CarrierConfig("999", "99")
	if err != nil {
		t.Fatal(err)
	}
	if got != other {
		t.Fatalf("configs %+v %+v", got, other)
	}
	want := app.Config{Name: "MVNO", Tethering: true}
	if got != want {
		t.Fatalf("config %+v", got)
	}
	lpa.privilege = false
	if _, err := application.CarrierConfig("001", "01"); !errors.Is(err, app.ErrNoPrivilege) {
		t.Fatalf("privilege: %v", err)
	}

	published := newApp(t, app.StrategyDefault, &fakeLPA{privilege: true}, &fakeCard{})
	def, err := published.CarrierConfig("001", "01")
	if err != nil {
		t.Fatal(err)
	}
	if def.Name != "MVNO" || !def.VoLTE || !def.MMS || !def.Tethering || def.WiFiCalling || def.RCS {
		t.Fatalf("default config %+v", def)
	}
}

func newApp(t *testing.T, strategy app.Strategy, lpa app.LPA, card app.Card) *app.App {
	t.Helper()
	application, err := app.New("MVNO", strategy, lpa, card)
	if err != nil {
		t.Fatal(err)
	}
	return application
}

type fakeLPA struct {
	downloads int
	deletes   int
	privilege bool
	manage    map[string]bool
	subs      []bundle.Subscription
	outcome   bundle.Outcome
	err       error
}

func (f *fakeLPA) Download(bundle.ActivationCode, bool) (bundle.Outcome, error) {
	f.downloads++
	return f.outcome, f.err
}

func (f *fakeLPA) Delete(string) error {
	f.deletes++
	return nil
}

func (f *fakeLPA) HasPrivilege() bool { return f.privilege }

func (f *fakeLPA) CanManage(iccid string) bool { return f.manage[iccid] }

func (f *fakeLPA) Subscriptions() []bundle.Subscription { return f.subs }

type fakeCard struct {
	opens    int
	closes   int
	failOpen int
	sw       uint16
	body     []byte
	aid      []byte
	cla      byte
	ins      byte
	p1       byte
	p2       byte
	le       int
}

func (f *fakeCard) OpenLogicalChannel(aid []byte) (int, error) {
	f.opens++
	f.aid = append([]byte(nil), aid...)
	if f.opens <= f.failOpen {
		return 0, errors.New("channel will not open")
	}
	return 1, nil
}

func (f *fakeCard) CloseLogicalChannel(int) error {
	f.closes++
	return nil
}

func (f *fakeCard) Transmit(_ int, cla, ins, p1, p2 byte, le int) ([]byte, uint16, error) {
	f.cla, f.ins, f.p1, f.p2, f.le = cla, ins, p1, p2, le
	sw := f.sw
	if sw == 0 {
		sw = 0x9000
	}
	return append([]byte(nil), f.body...), sw, nil
}
