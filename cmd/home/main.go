// Command home is the subscriber service. It listens for a tower and answers
// Authentication-Information and Update-Location.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/TheFrozenFire/pseudo-mvno/home"
	"github.com/TheFrozenFire/pseudo-mvno/link"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:3868", "address to listen on")
	host := flag.String("host", "hss.home.mvno.test", "Origin-Host")
	realm := flag.String("realm", "home.mvno.test", "Origin-Realm")
	imsi := flag.String("imsi", "001010000000001", "subscriber IMSI")
	msisdn := flag.String("msisdn", "15555550100", "subscriber MSISDN")
	latency := flag.Duration("latency", 0, "base delay applied to each sent segment")
	flag.Parse()

	svc, err := home.New(*host, *realm, []home.Subscriber{{
		IMSI:   *imsi,
		MSISDN: *msisdn,
		Vector: home.Vector{
			RAND:  bytes.Repeat([]byte{0x11}, 16),
			XRES:  bytes.Repeat([]byte{0x22}, 8),
			AUTN:  bytes.Repeat([]byte{0x33}, 16),
			KASME: bytes.Repeat([]byte{0x44}, 32),
		},
	}})
	if err != nil {
		fail(err)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fail(err)
	}
	errc := make(chan error, 1)
	go func() {
		errc <- svc.Serve(link.WrapListener(ln, link.Params{Latency: *latency}))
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
