package attach

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/TheFrozenFire/pseudo-mvno/handset"
	"github.com/TheFrozenFire/pseudo-mvno/handset/bundle"
	"github.com/TheFrozenFire/pseudo-mvno/home"
	"github.com/TheFrozenFire/pseudo-mvno/link"
	"github.com/TheFrozenFire/pseudo-mvno/sctp"
	"github.com/TheFrozenFire/pseudo-mvno/tower"
)

const (
	homeHost   = "hss.home.mvno.test"
	homeRealm  = "home.mvno.test"
	towerHost  = "mme.tower01.visited.test"
	towerRealm = "visited.test"
	imsi       = "001010000000001"
	msisdn     = "15555550100"
	eid        = "89049032000000000000000000000001"
	iccid      = "8900101200000000001"
)

func testCredential() bundle.Credential {
	return bundle.Credential{
		K:   mustHex("465b5ce8b199b49faa5f0a2ee238a6bc"),
		OPc: mustHex("cd63cb71954a9f4e48a5994e37a02baf"),
	}
}

func testSubscriber() home.Subscriber {
	cred := testCredential()
	return home.Subscriber{IMSI: imsi, MSISDN: msisdn, K: cred.K, OPc: cred.OPc}
}

func testHandset(t *testing.T, cred bundle.Credential) *handset.Handset {
	t.Helper()
	card, err := bundle.NewEUICC(eid)
	if err != nil {
		t.Fatal(err)
	}
	err = card.Install(bundle.Profile{
		ICCID:    iccid,
		IMSI:     imsi,
		BoundEID: eid,
		Operator: bundle.Operator{MCCMNC: "00101", SPN: "MVNO"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := card.Personalize(iccid, cred); err != nil {
		t.Fatal(err)
	}
	if err := card.Enable(iccid); err != nil {
		t.Fatal(err)
	}
	return &handset.Handset{Card: card, Bundle: testBundle(t)}
}

func testBundle(t *testing.T) bundle.Bundle {
	t.Helper()
	b, err := bundle.New(
		bundle.Match{MCCMNC: "00101", SPN: "MVNO"},
		"internet",
		"ims",
		"ims.mvno.test",
		"entitlement.mvno.test",
		"",
		"",
	)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func keysMatch(t *testing.T, phone *handset.Handset, tw *tower.Tower) {
	t.Helper()
	got, ok := phone.KASME()
	if !ok {
		t.Fatal("handset did not derive KASME")
	}
	want, ok := tw.KASME(imsi)
	if !ok {
		t.Fatal("tower has no KASME")
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("handset KASME %x, tower KASME %x", got, want)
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
	serverPkt, clientPkt := link.PacketPipe(params)
	ln, err := sctp.Listen(serverPkt)
	if err != nil {
		svc.Close()
		t.Fatalf("Listen: %v", err)
	}
	errc := make(chan error, 1)
	go func() {
		errc <- svc.Serve(ln)
	}()
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	conn, err := sctp.Dial(dialCtx, clientPkt, serverPkt.LocalAddr())
	dialCancel()
	if err != nil {
		svc.Close()
		t.Fatalf("Dial: %v", err)
	}
	tw := &tower.Tower{
		Host:        towerHost,
		Realm:       towerRealm,
		VisitedPLMN: []byte{0x00, 0xF1, 0x10},
	}
	if err := tw.Connect(conn); err != nil {
		conn.Close()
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

func TestHandsetAnswersTheChallengeBeforeLocationIsRecorded(t *testing.T) {
	sub := testSubscriber()
	for _, tc := range []struct {
		name   string
		params link.Params
	}{
		{name: "immediate link"},
		{name: "constant latency", params: link.Params{Latency: 10 * time.Millisecond}},
		{name: "one dropped datagram", params: link.Params{Disposition: func(seq int) link.Disposition {
			if seq == 0 {
				return link.Disposition{Drop: true}
			}
			return link.Disposition{}
		}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := startPeers(t, sub, tc.params)
			phone := testHandset(t, testCredential())
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := phone.Attach(ctx, p.tower); err != nil {
				t.Fatalf("Attach: %v", err)
			}
			keysMatch(t, phone, p.tower)
			got, ok := p.tower.MSISDN(sub.IMSI)
			if !ok || got != sub.MSISDN {
				t.Fatalf("MSISDN = %q, ok %v", got, ok)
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

func TestWrongKeyIsRejectedAndHasNoLocation(t *testing.T) {
	p := startPeers(t, testSubscriber(), link.Params{})
	cred := testCredential()
	cred.K = bytes.Repeat([]byte{0x01}, 16)
	phone := testHandset(t, cred)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := phone.Attach(ctx, p.tower)
	if !errors.Is(err, tower.ErrMACFailure) {
		t.Fatalf("Attach error = %v", err)
	}
	if _, ok := phone.KASME(); ok {
		t.Fatal("handset kept a key after MAC failure")
	}
	if _, ok := p.home.Location(imsi); ok {
		t.Fatal("location recorded after a rejected challenge")
	}
}

func TestStaleHomeSequenceResynchronises(t *testing.T) {
	p := startPeers(t, testSubscriber(), link.Params{})
	cred := testCredential()
	cred.AcceptedSEQ = 40
	phone := testHandset(t, cred)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := phone.Attach(ctx, p.tower); err != nil {
		t.Fatalf("Attach: %v", err)
	}
	keysMatch(t, phone, p.tower)
	host, ok := p.home.Location(imsi)
	if !ok || host != towerHost {
		t.Fatalf("location = %q, ok %v", host, ok)
	}
}

func TestUnknownIMSIIsRejectedAndHasNoLocation(t *testing.T) {
	p := startPeers(t, testSubscriber(), link.Params{})
	const unknown = "001010000000099"
	card, err := bundle.NewEUICC("89049032000000000000000000000002")
	if err != nil {
		t.Fatal(err)
	}
	if err := card.Install(bundle.Profile{
		ICCID:    "8900101200000000002",
		IMSI:     unknown,
		BoundEID: card.EID(),
		Operator: bundle.Operator{MCCMNC: "00101"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := card.Personalize("8900101200000000002", testCredential()); err != nil {
		t.Fatal(err)
	}
	if err := card.Enable("8900101200000000002"); err != nil {
		t.Fatal(err)
	}
	b, err := bundle.New(bundle.Match{MCCMNC: "00101"}, "internet", "ims", "ims.mvno.test", "entitlement.mvno.test", "", "")
	if err != nil {
		t.Fatal(err)
	}
	phone := &handset.Handset{Card: card, Bundle: b}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err = phone.Attach(ctx, p.tower)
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
