package attach

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/TheFrozenFire/pseudo-mvno/handset"
	"github.com/TheFrozenFire/pseudo-mvno/home"
	"github.com/TheFrozenFire/pseudo-mvno/link"
	"github.com/TheFrozenFire/pseudo-mvno/tower"
)

const (
	partnerHost  = "mme.roam01.partner.test"
	partnerRealm = "partner.test"
)

func TestRoamingPartnerAttachesOnItsOwnLink(t *testing.T) {
	sub := testSubscriber()
	svc, err := home.New(homeHost, homeRealm, []home.Subscriber{sub})
	if err != nil {
		t.Fatalf("home.New: %v", err)
	}
	sw := link.NewSwitch()
	errc := make(chan error, 1)
	go func() {
		errc <- svc.Serve(sw)
	}()

	homeConn, err := sw.Dial(link.Params{})
	if err != nil {
		svc.Close()
		t.Fatalf("Dial home tower: %v", err)
	}
	visited := &tower.Tower{
		Host:        towerHost,
		Realm:       towerRealm,
		VisitedPLMN: []byte{0x00, 0xF1, 0x10},
	}
	if err := visited.Connect(homeConn); err != nil {
		svc.Close()
		t.Fatalf("Connect visited: %v", err)
	}

	partnerConn, err := sw.Dial(link.Params{Latency: 10 * time.Millisecond})
	if err != nil {
		visited.Close()
		svc.Close()
		t.Fatalf("Dial partner: %v", err)
	}
	partner := &tower.Tower{
		Host:        partnerHost,
		Realm:       partnerRealm,
		VisitedPLMN: []byte{0x62, 0xF2, 0x20}, // TBCD MCC 262, MNC 02
	}
	if err := partner.Connect(partnerConn); err != nil {
		visited.Close()
		svc.Close()
		t.Fatalf("Connect partner: %v", err)
	}

	t.Cleanup(func() {
		partner.Close()
		visited.Close()
		if err := svc.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		if err := <-errc; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	phone := handset.Handset{IMSI: sub.IMSI}
	if _, err := phone.Attach(ctx, visited); err != nil {
		t.Fatalf("visited Attach: %v", err)
	}
	host, ok := svc.Location(sub.IMSI)
	if !ok || host != towerHost {
		t.Fatalf("location after visited attach = %q, ok %v", host, ok)
	}

	got, err := phone.Attach(ctx, partner)
	if err != nil {
		t.Fatalf("partner Attach: %v", err)
	}
	if !bytes.Equal(got.RAND, sub.Vector.RAND) ||
		!bytes.Equal(got.XRES, sub.Vector.XRES) ||
		!bytes.Equal(got.AUTN, sub.Vector.AUTN) ||
		!bytes.Equal(got.KASME, sub.Vector.KASME) {
		t.Fatalf("vector RAND %x XRES %x AUTN %x KASME %x", got.RAND, got.XRES, got.AUTN, got.KASME)
	}
	if got.MSISDN != sub.MSISDN {
		t.Fatalf("MSISDN = %q, want %q", got.MSISDN, sub.MSISDN)
	}
	host, ok = svc.Location(sub.IMSI)
	if !ok || host != partnerHost {
		t.Fatalf("location after roaming attach = %q, ok %v", host, ok)
	}
}
