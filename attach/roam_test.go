package attach

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/TheFrozenFire/pseudo-mvno/home"
	"github.com/TheFrozenFire/pseudo-mvno/link"
	"github.com/TheFrozenFire/pseudo-mvno/sctp"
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
	sw := link.NewPacketSwitch()
	ln, err := sctp.Listen(sw)
	if err != nil {
		svc.Close()
		t.Fatalf("Listen: %v", err)
	}
	errc := make(chan error, 1)
	go func() {
		errc <- svc.Serve(ln)
	}()

	homeConn, err := dialTower(sw, link.Params{})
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

	partnerConn, err := dialTower(sw, link.Params{Latency: 10 * time.Millisecond})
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
	phone := testHandset(t, testCredential())
	if err := phone.Attach(ctx, visited); err != nil {
		t.Fatalf("visited Attach: %v", err)
	}
	keysMatch(t, phone, visited)
	host, ok := svc.Location(sub.IMSI)
	if !ok || host != towerHost {
		t.Fatalf("location after visited attach = %q, ok %v", host, ok)
	}
	first, _ := phone.KASME()

	if err := phone.Attach(ctx, partner); err != nil {
		t.Fatalf("partner Attach: %v", err)
	}
	keysMatch(t, phone, partner)
	second, _ := phone.KASME()
	if bytes.Equal(first, second) {
		t.Fatal("roaming attach reused the visited KASME")
	}
	if got, ok := partner.MSISDN(sub.IMSI); !ok || got != sub.MSISDN {
		t.Fatalf("MSISDN = %q, ok %v", got, ok)
	}
	host, ok = svc.Location(sub.IMSI)
	if !ok || host != partnerHost {
		t.Fatalf("location after roaming attach = %q, ok %v", host, ok)
	}
}

func dialTower(sw *link.PacketSwitch, p link.Params) (net.Conn, error) {
	pc, err := sw.Dial(p)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return sctp.Dial(ctx, pc, sw.LocalAddr())
}
