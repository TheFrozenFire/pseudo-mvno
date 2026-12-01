// Command tower attaches one handset to a home service.
package main

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/TheFrozenFire/pseudo-mvno/handset"
	"github.com/TheFrozenFire/pseudo-mvno/handset/bundle"
	"github.com/TheFrozenFire/pseudo-mvno/link"
	"github.com/TheFrozenFire/pseudo-mvno/sctp"
	"github.com/TheFrozenFire/pseudo-mvno/tower"
)

const (
	defaultK   = "465b5ce8b199b49faa5f0a2ee238a6bc"
	defaultOPc = "cd63cb71954a9f4e48a5994e37a02baf"
	cardEID    = "89049032000000000000000000000001"
	cardICCID  = "8900101200000000001"
)

func main() {
	addr := flag.String("home", "", "home service address")
	host := flag.String("host", "mme.tower01.visited.test", "Origin-Host")
	realm := flag.String("realm", "visited.test", "Origin-Realm")
	imsi := flag.String("imsi", "001010000000001", "handset IMSI")
	plmn := flag.String("plmn", "00f110", "visited PLMN, 3 octets in hex")
	key := flag.String("k", defaultK, "subscriber key K, hex")
	opc := flag.String("opc", defaultOPc, "operator variant OPc, hex")
	latency := flag.Duration("latency", 0, "base delay applied to each sent datagram")
	timeout := flag.Duration("timeout", 5*time.Second, "how long the attach may take")
	flag.Parse()
	if *addr == "" {
		fail(fmt.Errorf("home address is required"))
	}
	visited, err := hex.DecodeString(*plmn)
	if err != nil || len(visited) != 3 {
		fail(fmt.Errorf("plmn %q is not 3 octets", *plmn))
	}
	k, err := hex.DecodeString(*key)
	if err != nil || len(k) != 16 {
		fail(fmt.Errorf("k is not 16 bytes"))
	}
	op, err := hex.DecodeString(*opc)
	if err != nil || len(op) != 16 {
		fail(fmt.Errorf("opc is not 16 bytes"))
	}
	card, err := bundle.NewEUICC(cardEID)
	if err != nil {
		fail(err)
	}
	if err := card.Install(bundle.Profile{
		ICCID:    cardICCID,
		IMSI:     *imsi,
		BoundEID: cardEID,
		Operator: bundle.Operator{MCCMNC: "00101"},
	}); err != nil {
		fail(err)
	}
	if err := card.Personalize(cardICCID, bundle.Credential{K: k, OPc: op}); err != nil {
		fail(err)
	}
	if err := card.Enable(cardICCID); err != nil {
		fail(err)
	}

	raddr, err := net.ResolveUDPAddr("udp", *addr)
	if err != nil {
		fail(err)
	}
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		fail(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	conn, err := sctp.Dial(ctx, link.WrapPacket(pc, link.Params{Latency: *latency}), raddr)
	if err != nil {
		fail(err)
	}
	tw := &tower.Tower{Host: *host, Realm: *realm, VisitedPLMN: visited}
	if err := tw.Connect(conn); err != nil {
		conn.Close()
		fail(err)
	}
	defer tw.Close()
	b, err := bundle.New(
		bundle.Match{MCCMNC: "00101"},
		"internet",
		"ims",
		"ims.mvno.test",
		"entitlement.mvno.test",
		"",
		"",
	)
	if err != nil {
		fail(err)
	}
	phone := &handset.Handset{Card: card, Bundle: b}
	if err := phone.Attach(ctx, tw); err != nil {
		fail(err)
	}
	number, ok := tw.MSISDN(*imsi)
	if !ok {
		fail(fmt.Errorf("tower has no MSISDN"))
	}
	kasme, ok := tw.KASME(*imsi)
	if !ok {
		fail(fmt.Errorf("tower has no KASME"))
	}
	fmt.Printf("msisdn=%s\nkasme=%x\n", number, kasme)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
