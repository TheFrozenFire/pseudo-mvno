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
	"github.com/TheFrozenFire/pseudo-mvno/link"
	"github.com/TheFrozenFire/pseudo-mvno/tower"
)

func main() {
	addr := flag.String("home", "", "home service address")
	host := flag.String("host", "mme.tower01.visited.test", "Origin-Host")
	realm := flag.String("realm", "visited.test", "Origin-Realm")
	imsi := flag.String("imsi", "001010000000001", "handset IMSI")
	plmn := flag.String("plmn", "00f110", "visited PLMN, 3 octets in hex")
	latency := flag.Duration("latency", 0, "base delay applied to each sent segment")
	timeout := flag.Duration("timeout", 5*time.Second, "how long the attach may take")
	flag.Parse()
	if *addr == "" {
		fail(fmt.Errorf("home address is required"))
	}
	visited, err := hex.DecodeString(*plmn)
	if err != nil || len(visited) != 3 {
		fail(fmt.Errorf("plmn %q is not 3 octets", *plmn))
	}

	raw, err := net.Dial("tcp", *addr)
	if err != nil {
		fail(err)
	}
	tw := &tower.Tower{Host: *host, Realm: *realm, VisitedPLMN: visited}
	if err := tw.Connect(link.Wrap(raw, link.Params{Latency: *latency})); err != nil {
		fail(err)
	}
	defer tw.Close()

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	got, err := (handset.Handset{IMSI: *imsi}).Attach(ctx, tw)
	if err != nil {
		fail(err)
	}
	fmt.Printf("msisdn=%s\nrand=%x\nxres=%x\nautn=%x\nkasme=%x\n", got.MSISDN, got.RAND, got.XRES, got.AUTN, got.KASME)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
