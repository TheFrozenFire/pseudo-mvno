// Package testbed runs one handset from an empty eUICC through profile
// installation and attach. The parties stay in their own packages. This
// package wires them over simulated links.
package testbed

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/TheFrozenFire/pseudo-mvno/gateway"
	"github.com/TheFrozenFire/pseudo-mvno/handset"
	"github.com/TheFrozenFire/pseudo-mvno/handset/app"
	"github.com/TheFrozenFire/pseudo-mvno/handset/bundle"
	"github.com/TheFrozenFire/pseudo-mvno/home"
	"github.com/TheFrozenFire/pseudo-mvno/link"
	"github.com/TheFrozenFire/pseudo-mvno/sctp"
	"github.com/TheFrozenFire/pseudo-mvno/smdp"
	"github.com/TheFrozenFire/pseudo-mvno/tower"
)

const (
	homeHost   = "hss.home.mvno.test"
	homeRealm  = "home.mvno.test"
	towerHost  = "mme.tower01.visited.test"
	towerRealm = "visited.test"
	smdpHost   = "smdp.mvno.test"
	matchingID = "match-1"
	eid        = "89049032000000000000000000000001"
	iccid      = "8900101200000000001"
	imsi       = "001010000000001"
	msisdn     = "15555550100"
	mccmnc     = "00101"
	spn        = "MVNO"
)

// Config is the simulated network for one run. The zero value is the default
// subscriber with no added delay.
type Config struct {
	// Latency is the base delay on each simulated link.
	Latency time.Duration
}

// Report is the observable outcome of one run. The session keys are not
// part of the printed result.
type Report struct {
	ICCID          string
	IMSI           string
	MSISDN         string
	Internet       net.IP
	IMS            net.IP
	Location       string
	Recorded       bool
	SecondDownload error

	handsetKey []byte
	towerKey   []byte
}

// Run activates the eUICC from the SM-DP+, then attaches the handset and
// opens the internet and ims bearers. The card starts with no profile. A
// second download of the same matching ID is refused and leaves the
// installed profile in place.
func Run(ctx context.Context, cfg Config) (Report, error) {
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	params := link.Params{Latency: cfg.Latency}
	k, opc, err := subscriberKey()
	if err != nil {
		return Report{}, err
	}
	card, lpa, application, err := activate(ctx, params, k, opc)
	if err != nil {
		return Report{}, err
	}
	if _, ok := card.Profile(iccid); !ok {
		return Report{}, errors.New("profile was not installed")
	}
	if err := card.Disable(iccid); err != nil {
		return Report{}, err
	}
	_, second := lpa.Download(activation(), false)
	if !errors.Is(second, smdp.ErrAlreadyDownloaded) {
		return Report{}, fmt.Errorf("second download: %w", second)
	}
	if _, ok := card.Profile(iccid); !ok {
		return Report{}, errors.New("refused download removed the profile")
	}
	if err := card.Enable(iccid); err != nil {
		return Report{}, err
	}
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}

	radio, err := bundle.New(
		bundle.Match{MCCMNC: mccmnc, SPN: spn},
		"internet", "ims", "ims.mvno.test", "entitlement.mvno.test", "", "",
	)
	if err != nil {
		return Report{}, err
	}
	phone := &handset.Handset{Card: card, Bundle: radio, App: application}

	var stops []func() error
	defer func() {
		for i := len(stops) - 1; i >= 0; i-- {
			_ = stops[i]()
		}
	}()

	svc, tw, stopHome, err := connect(ctx, params, k, opc)
	if stopHome != nil {
		stops = append(stops, stopHome)
	}
	if err != nil {
		return Report{}, err
	}
	stops = append(stops, func() error {
		tw.Close()
		return nil
	})

	if err := phone.Attach(ctx, tw); err != nil {
		return Report{}, err
	}
	internet, ims, stopPlane, err := bearers(ctx, params, phone, tw)
	stops = append(stops, stopPlane)
	if err != nil {
		return Report{}, err
	}

	host, ok := svc.Location(imsi)
	if !ok || host != towerHost {
		return Report{}, fmt.Errorf("home location %q", host)
	}
	handsetKey, ok := phone.KASME()
	if !ok {
		return Report{}, errors.New("handset has no session key")
	}
	towerKey, ok := tw.KASME(imsi)
	if !ok || len(handsetKey) == 0 || !bytesEqual(handsetKey, towerKey) {
		return Report{}, errors.New("session keys differ")
	}
	number, ok := tw.MSISDN(imsi)
	if !ok {
		return Report{}, errors.New("tower has no MSISDN")
	}
	return Report{
		ICCID: iccid, IMSI: imsi, MSISDN: number,
		Internet: append(net.IP(nil), internet...), IMS: append(net.IP(nil), ims...),
		Location: host, Recorded: application.Recorded(iccid), SecondDownload: second,
		handsetKey: append([]byte(nil), handsetKey...), towerKey: append([]byte(nil), towerKey...),
	}, nil
}

func activate(ctx context.Context, params link.Params, k, opc []byte) (*bundle.EUICC, *bundle.Platform, *app.App, error) {
	cert := []byte("mvno-app")
	dep, err := smdp.Deploy(smdpHost, smdp.Order{
		MatchingID: matchingID,
		ICCID:      iccid,
		IMSI:       imsi,
		BoundEID:   eid,
		MCCMNC:     mccmnc,
		SPN:        spn,
		Class:      string(bundle.ClassShared),
		Access:     [][]byte{cert},
		K:          k,
		OPc:        opc,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	card, err := bundle.NewEUICC(eid)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(card.ICCIDs()) != 0 {
		return nil, nil, nil, errors.New("eUICC already holds a profile")
	}
	id, err := dep.Identity(eid)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := card.Provision(id); err != nil {
		return nil, nil, nil, err
	}
	lpa := bundle.NewPlatform(card, cert)
	lpa.SetContext(ctx)
	server := dep.Server()
	lpa.SetDial(func(address string) (net.Conn, func() error, error) {
		if address != smdpHost {
			return nil, nil, bundle.ErrNoProfile
		}
		left, right := link.Pipe(params)
		errc := make(chan error, 1)
		go func() { errc <- server.ServeConn(right) }()
		return left, func() error { return <-errc }, nil
	})
	application, err := app.New(spn, app.StrategyDefault, lpa, card)
	if err != nil {
		return nil, nil, nil, err
	}
	if _, err := application.Download(activation().String(), true, "", false); err != nil {
		return nil, nil, nil, err
	}
	return card, lpa, application, nil
}

func connect(ctx context.Context, params link.Params, k, opc []byte) (*home.Service, *tower.Tower, func() error, error) {
	svc, err := home.New(homeHost, homeRealm, []home.Subscriber{{
		IMSI: imsi, MSISDN: msisdn, K: append([]byte(nil), k...), OPc: append([]byte(nil), opc...),
	}})
	if err != nil {
		return nil, nil, nil, err
	}
	serverPkt, clientPkt := link.PacketPipe(params)
	ln, err := sctp.Listen(serverPkt)
	if err != nil {
		_ = svc.Close()
		_ = serverPkt.Close()
		_ = clientPkt.Close()
		return nil, nil, nil, err
	}
	errc := make(chan error, 1)
	go func() {
		errc <- svc.Serve(ln)
	}()
	stop := func() error {
		cerr := svc.Close()
		if serr := <-errc; serr != nil && cerr == nil {
			cerr = serr
		}
		return cerr
	}
	conn, err := sctp.Dial(ctx, clientPkt, serverPkt.LocalAddr())
	if err != nil {
		_ = stop()
		return nil, nil, nil, err
	}
	tw := &tower.Tower{
		Host:        towerHost,
		Realm:       towerRealm,
		VisitedPLMN: []byte{0x00, 0xF1, 0x10},
	}
	if err := tw.Connect(conn); err != nil {
		_ = conn.Close()
		_ = stop()
		return nil, nil, nil, err
	}
	return svc, tw, stop, nil
}

func bearers(ctx context.Context, params link.Params, phone *handset.Handset, tw *tower.Tower) (net.IP, net.IP, func() error, error) {
	gw := gateway.New()
	inGW, inTower := link.Pipe(params)
	imsGW, imsTower := link.Pipe(params)
	errc := make(chan error, 2)
	go func() { errc <- gw.Serve(inGW) }()
	go func() { errc <- gw.Serve(imsGW) }()
	stop := func() error {
		gw.Close()
		_ = inGW.Close()
		_ = inTower.Close()
		_ = imsGW.Close()
		_ = imsTower.Close()
		var err error
		for range 2 {
			if serr := <-errc; serr != nil && err == nil {
				err = serr
			}
		}
		return err
	}
	if err := phone.Sessions(ctx, tw, inTower, imsTower); err != nil {
		return nil, nil, stop, err
	}
	internet, ok := phone.Bearer("internet")
	if !ok {
		return nil, nil, stop, errors.New("internet bearer is missing")
	}
	ims, ok := phone.Bearer("ims")
	if !ok {
		return nil, nil, stop, errors.New("ims bearer is missing")
	}
	return internet.Addr, ims.Addr, stop, nil
}

func activation() bundle.ActivationCode {
	return bundle.ActivationCode{SMDP: smdpHost, MatchingID: matchingID}
}

func subscriberKey() ([]byte, []byte, error) {
	k, err := hex.DecodeString("465b5ce8b199b49faa5f0a2ee238a6bc")
	if err != nil {
		return nil, nil, err
	}
	opc, err := hex.DecodeString("cd63cb71954a9f4e48a5994e37a02baf")
	if err != nil {
		return nil, nil, err
	}
	return k, opc, nil
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}
