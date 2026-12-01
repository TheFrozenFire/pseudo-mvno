// Command home is the subscriber service. It listens for a tower and answers
// Authentication-Information and Update-Location.
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/TheFrozenFire/pseudo-mvno/home"
	"github.com/TheFrozenFire/pseudo-mvno/link"
	"github.com/TheFrozenFire/pseudo-mvno/sctp"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:3868", "address to listen on")
	host := flag.String("host", "hss.home.mvno.test", "Origin-Host")
	realm := flag.String("realm", "home.mvno.test", "Origin-Realm")
	imsi := flag.String("imsi", "001010000000001", "subscriber IMSI")
	msisdn := flag.String("msisdn", "15555550100", "subscriber MSISDN")
	key := flag.String("k", "465b5ce8b199b49faa5f0a2ee238a6bc", "subscriber key K, hex")
	opc := flag.String("opc", "cd63cb71954a9f4e48a5994e37a02baf", "operator variant OPc, hex")
	latency := flag.Duration("latency", 0, "base delay applied to each sent datagram")
	flag.Parse()
	k, err := hex.DecodeString(*key)
	if err != nil || len(k) != 16 {
		fail(fmt.Errorf("k is not 16 bytes"))
	}
	op, err := hex.DecodeString(*opc)
	if err != nil || len(op) != 16 {
		fail(fmt.Errorf("opc is not 16 bytes"))
	}

	svc, err := home.New(*host, *realm, []home.Subscriber{{
		IMSI:   *imsi,
		MSISDN: *msisdn,
		K:      k,
		OPc:    op,
	}})
	if err != nil {
		fail(err)
	}
	pc, err := net.ListenPacket("udp", *listen)
	if err != nil {
		fail(err)
	}
	ln, err := sctp.Listen(link.WrapPacket(pc, link.Params{Latency: *latency}))
	if err != nil {
		_ = pc.Close()
		fail(err)
	}
	errc := make(chan error, 1)
	go func() {
		errc <- svc.Serve(ln)
	}()
	fmt.Printf("listening %s\n", ln.Addr())

	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	select {
	case <-sigs:
		if err := svc.Close(); err != nil {
			fail(err)
		}
		if err := <-errc; err != nil {
			fail(err)
		}
	case err := <-errc:
		if err != nil {
			fail(err)
		}
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
