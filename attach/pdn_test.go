package attach

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/TheFrozenFire/pseudo-mvno/gateway"
	"github.com/TheFrozenFire/pseudo-mvno/handset"
	"github.com/TheFrozenFire/pseudo-mvno/handset/bundle"
	"github.com/TheFrozenFire/pseudo-mvno/link"
	"github.com/TheFrozenFire/pseudo-mvno/tower"
)

func TestAttachOpensTheInternetAndIMSTunnels(t *testing.T) {
	p := startPeers(t, testSubscriber(), link.Params{})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	phone := testHandset(t, testCredential())
	if err := phone.Attach(ctx, p.tower); err != nil {
		t.Fatalf("Attach: %v", err)
	}
	points, ok := p.tower.Subscription(imsi)
	if !ok {
		t.Fatal("tower has no subscription")
	}
	if !accessPoint(points, "internet", 1, true, 9, 9, false, true, 50_000_000, 150_000_000) {
		t.Fatalf("internet = %+v", points)
	}
	if !accessPoint(points, "ims", 2, false, 5, 1, true, false, 1_000_000, 1_000_000) {
		t.Fatalf("ims = %+v", points)
	}

	gw, internet, ims := twoTunnels(t)
	if err := phone.Sessions(ctx, p.tower, internet, ims); err != nil {
		t.Fatalf("Sessions: %v", err)
	}
	assertBearer(t, phone, "internet", 5, 9, net.IPv4(10, 8, 0, 2))
	assertBearer(t, phone, "ims", 6, 5, net.IPv4(10, 8, 1, 2))
	assertTunnel(t, gw, "internet", 9, 9, false, true, 50_000, 150_000, net.IPv4(10, 8, 0, 2))
	assertTunnel(t, gw, "ims", 5, 1, true, false, 1_000, 1_000, net.IPv4(10, 8, 1, 2))

	if err := phone.Send(ctx, p.tower, net.IPv4(10, 8, 0, 1), []byte("web")); err != nil {
		t.Fatal(err)
	}
	if err := phone.Send(ctx, p.tower, net.IPv4(10, 8, 1, 1), []byte("sip")); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for range 2 {
		pkt, err := gw.Next(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got[pkt.APN] = string(pkt.Payload)
	}
	if got["internet"] != "web" || got["ims"] != "sip" {
		t.Fatalf("uplink = %v", got)
	}
	if err := gw.Send(imsi, "ims", []byte("ring")); err != nil {
		t.Fatal(err)
	}
	payload, err := phone.Receive(ctx, p.tower, "ims")
	if err != nil {
		t.Fatal(err)
	}
	if string(payload) != "ring" {
		t.Fatalf("downlink = %q", payload)
	}
}

func TestTheBundleChoosesWhichAccessPointsAreRequested(t *testing.T) {
	p := startPeers(t, testSubscriber(), link.Params{})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	phone := testHandset(t, testCredential())
	dataOnly, err := bundle.New(
		bundle.Match{MCCMNC: "00101", SPN: "MVNO"},
		"internet",
		"",
		"",
		"entitlement.mvno.test",
		"",
		"",
	)
	if err != nil {
		t.Fatal(err)
	}
	phone.Bundle = dataOnly
	if err := phone.Attach(ctx, p.tower); err != nil {
		t.Fatalf("Attach: %v", err)
	}
	if _, ok := p.tower.Subscription(imsi); !ok {
		t.Fatal("tower has no subscription")
	}
	gwConn, towerConn := link.Pipe(link.Params{})
	gw := gateway.New()
	errc := make(chan error, 1)
	go func() { errc <- gw.Serve(gwConn) }()
	t.Cleanup(func() {
		_ = gwConn.Close()
		_ = towerConn.Close()
		<-errc
	})
	if _, err := phone.Session(ctx, p.tower, "ims", towerConn); err == nil {
		t.Fatal("IMS tunnel opened without an IMS setting")
	}
	if _, err := phone.Session(ctx, p.tower, "internet", towerConn); err != nil {
		t.Fatalf("internet session: %v", err)
	}
}

func TestAttachRejectsAnUnsubscribedAccessPoint(t *testing.T) {
	p := startPeers(t, testSubscriber(), link.Params{})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	phone := testHandset(t, testCredential())
	other, err := bundle.New(
		bundle.Match{MCCMNC: "00101", SPN: "MVNO"},
		"corp",
		"",
		"",
		"entitlement.mvno.test",
		"",
		"",
	)
	if err != nil {
		t.Fatal(err)
	}
	phone.Bundle = other
	err = phone.Attach(ctx, p.tower)
	if !errors.Is(err, tower.ErrNotDefaultAccessPoint) && !errors.Is(err, tower.ErrAccessPointNotSubscribed) {
		t.Fatalf("Attach error = %v", err)
	}
	if _, ok := phone.Bearer("corp"); ok {
		t.Fatal("unsubscribed access point has a bearer")
	}
}

func accessPoint(points []tower.AccessPoint, name string, id uint32, def bool, qci, priority uint32, preempt, vulnerable bool, ul, dl uint32) bool {
	for _, point := range points {
		if point.Name != name {
			continue
		}
		return point.ContextID == id && point.Default == def && point.IPv4 &&
			uint32(point.QCI) == qci && point.Priority == priority &&
			point.Preempt == preempt && point.Vulnerable == vulnerable &&
			point.Uplink == ul && point.Downlink == dl
	}
	return false
}

func assertBearer(t *testing.T, phone *handset.Handset, apn string, id, qci byte, addr net.IP) {
	t.Helper()
	got, ok := phone.Bearer(apn)
	if !ok || got.ID != id || got.QCI != qci || !got.Addr.Equal(addr) {
		t.Fatalf("%s bearer = %+v ok %v", apn, got, ok)
	}
}

func assertTunnel(t *testing.T, gw *gateway.Gateway, apn string, qci, priority byte, preempt, vulnerable bool, ul, dl uint32, ue net.IP) {
	t.Helper()
	got, ok := gw.Tunnel(apn)
	if !ok || got.IMSI != imsi || got.QCI != qci || got.Priority != priority || got.Preempt != preempt || got.Vulnerable != vulnerable {
		t.Fatalf("%s tunnel = %+v ok %v", apn, got, ok)
	}
	if got.UplinkKbps != ul || got.DownlinkKbps != dl || !got.UE.Equal(ue) {
		t.Fatalf("%s tunnel = %+v", apn, got)
	}
}

func twoTunnels(t *testing.T) (*gateway.Gateway, net.Conn, net.Conn) {
	t.Helper()
	gw := gateway.New()
	inGW, inTower := link.Pipe(link.Params{})
	imsGW, imsTower := link.Pipe(link.Params{})
	errc := make(chan error, 2)
	go func() { errc <- gw.Serve(inGW) }()
	go func() { errc <- gw.Serve(imsGW) }()
	t.Cleanup(func() {
		_ = inGW.Close()
		_ = inTower.Close()
		_ = imsGW.Close()
		_ = imsTower.Close()
		for range 2 {
			if err := <-errc; err != nil {
				t.Errorf("gateway: %v", err)
			}
		}
	})
	return gw, inTower, imsTower
}
