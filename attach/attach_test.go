package attach

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/TheFrozenFire/pseudo-mvno/handset"
	"github.com/TheFrozenFire/pseudo-mvno/home"
	"github.com/TheFrozenFire/pseudo-mvno/link"
	"github.com/TheFrozenFire/pseudo-mvno/tower"
)

const (
	homeHost   = "hss.home.mvno.test"
	homeRealm  = "home.mvno.test"
	towerHost  = "mme.tower01.visited.test"
	towerRealm = "visited.test"
	imsi       = "001010000000001"
	msisdn     = "15555550100"
)

func testSubscriber() home.Subscriber {
	return home.Subscriber{
		IMSI:   imsi,
		MSISDN: msisdn,
		Vector: home.Vector{
			RAND:  bytes.Repeat([]byte{0x11}, 16),
			XRES:  bytes.Repeat([]byte{0x22}, 8),
			AUTN:  bytes.Repeat([]byte{0x33}, 16),
			KASME: bytes.Repeat([]byte{0x44}, 32),
		},
	}
}

type peers struct {
	home  *home.Service
	tower *tower.Tower
}

func startPeers(t *testing.T, sub home.Subscriber, params link.Params) peers {
	t.Helper()
	svc, err := home.New(homeHost, homeRealm, []home.Subscriber{sub})
	if err != nil {
		t.Fatalf("home.New: %v", err)
	}
	serverConn, clientConn := link.Pipe(params)
	errc := make(chan error, 1)
	go func() {
		errc <- svc.Serve(link.Listen(serverConn))
	}()
	tw := &tower.Tower{
		Host:        towerHost,
		Realm:       towerRealm,
		VisitedPLMN: []byte{0x00, 0xF1, 0x10},
	}
	if err := tw.Connect(clientConn); err != nil {
		svc.Close()
		t.Fatalf("Connect: %v", err)
	}
	t.Cleanup(func() {
		tw.Close()
		if err := svc.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		if err := <-errc; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return peers{home: svc, tower: tw}
}

func TestHandsetAttachReceivesTheStoredVectorAndRecordsTheTower(t *testing.T) {
	sub := testSubscriber()
	for _, tc := range []struct {
		name   string
		params link.Params
	}{
		{name: "immediate link"},
		{name: "constant latency", params: link.Params{Latency: 10 * time.Millisecond}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := startPeers(t, sub, tc.params)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			got, err := (handset.Handset{IMSI: sub.IMSI}).Attach(ctx, p.tower)
			if err != nil {
				t.Fatalf("Attach: %v", err)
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
			host, ok := p.home.Location(sub.IMSI)
			if !ok {
				t.Fatal("home service did not record a location")
			}
			if host != towerHost {
				t.Fatalf("location = %q, want %q", host, towerHost)
			}
		})
	}
}

func TestUnknownIMSIIsRejectedAndHasNoLocation(t *testing.T) {
	p := startPeers(t, testSubscriber(), link.Params{})
	const unknown = "001010000000099"
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := (handset.Handset{IMSI: unknown}).Attach(ctx, p.tower)
	if !errors.Is(err, tower.ErrUnknownSubscriber) {
		t.Fatalf("Attach error = %v, want unknown subscriber", err)
	}
	if host, ok := p.home.Location(unknown); ok {
		t.Fatalf("location recorded for unknown IMSI: %q", host)
	}
	if _, ok := p.home.Location(imsi); ok {
		t.Fatal("known subscriber was located without an attach")
	}
}
