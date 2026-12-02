package attach

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/TheFrozenFire/pseudo-mvno/gateway"
	"github.com/TheFrozenFire/pseudo-mvno/handset"
	"github.com/TheFrozenFire/pseudo-mvno/link"
)

func TestHandsetTrafficCrossesTheGateway(t *testing.T) {
	ue := net.IPv4(10, 8, 0, 2)
	gwAddr := net.IPv4(10, 8, 0, 1)
	for _, tc := range []struct {
		name   string
		params link.Params
	}{
		{name: "immediate"},
		{name: "latency", params: link.Params{Latency: 10 * time.Millisecond}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := startPeers(t, testSubscriber(), link.Params{})
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			phone := testHandset(t, testCredential())
			if err := phone.Attach(ctx, p.tower); err != nil {
				t.Fatalf("Attach: %v", err)
			}
			gw, _ := openUserPlane(t, p, phone, ctx, tc.params)
			h := phone
			if err := h.Send(ctx, p.tower, gwAddr, []byte("hello")); err != nil {
				t.Fatalf("Send: %v", err)
			}
			got, err := gw.Next(ctx)
			if err != nil {
				t.Fatalf("Next: %v", err)
			}
			if got.IMSI != imsi || string(got.Payload) != "hello" || !got.Src.Equal(ue) || !got.Dst.Equal(gwAddr) {
				t.Fatalf("uplink = %+v", got)
			}
			if err := gw.Send(imsi, "internet", []byte("ok")); err != nil {
				t.Fatalf("gateway Send: %v", err)
			}
			payload, err := h.Receive(ctx, p.tower, "internet")
			if err != nil {
				t.Fatalf("Receive: %v", err)
			}
			if string(payload) != "ok" {
				t.Fatalf("downlink = %q", payload)
			}
		})
	}
}

func TestDroppedUserPlaneSegmentDoesNotArrive(t *testing.T) {
	p := startPeers(t, testSubscriber(), link.Params{})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	h := testHandset(t, testCredential())
	if err := h.Attach(ctx, p.tower); err != nil {
		t.Fatalf("Attach: %v", err)
	}
	gw, _ := openUserPlane(t, p, h, ctx, link.Params{Disposition: func(seq int) link.Disposition {
		if seq == 1 {
			return link.Disposition{Drop: true}
		}
		return link.Disposition{}
	}})
	dst := net.IPv4(10, 8, 0, 1)
	if err := h.Send(ctx, p.tower, dst, []byte("one")); err != nil {
		t.Fatalf("Send one: %v", err)
	}
	if err := h.Send(ctx, p.tower, dst, []byte("two")); err != nil {
		t.Fatalf("Send two: %v", err)
	}
	got, err := gw.Next(ctx)
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	if string(got.Payload) != "two" {
		t.Fatalf("payload = %q", got.Payload)
	}
}

func openUserPlane(t *testing.T, p peers, phone *handset.Handset, ctx context.Context, params link.Params) (*gateway.Gateway, net.IP) {
	t.Helper()
	gwConn, towerConn := link.Pipe(params)
	gw := gateway.New()
	errc := make(chan error, 1)
	go func() {
		errc <- gw.Serve(gwConn)
	}()
	t.Cleanup(func() {
		gw.Close()
		_ = gwConn.Close()
		_ = towerConn.Close()
		if err := <-errc; err != nil {
			t.Errorf("gateway: %v", err)
		}
	})
	ue, err := phone.Session(ctx, p.tower, "internet", towerConn)
	if err != nil {
		t.Fatalf("Session: %v", err)
	}
	if !ue.Equal(net.IPv4(10, 8, 0, 2)) {
		t.Fatalf("UE address = %s", ue)
	}
	return gw, ue
}
