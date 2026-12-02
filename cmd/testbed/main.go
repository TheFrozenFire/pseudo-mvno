// Command testbed is the primary entrypoint. It runs one handset from an
// empty eUICC through profile installation and attach.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/TheFrozenFire/pseudo-mvno/testbed"
)

func main() {
	latency := flag.Duration("latency", 0, "base delay on each simulated link")
	timeout := flag.Duration("timeout", 5*time.Second, "how long the run may take")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	report, err := testbed.Run(ctx, testbed.Config{Latency: *latency})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("iccid=%s\nimsi=%s\nmsisdn=%s\ninternet=%s\nims=%s\nsession key matches\n",
		report.ICCID, report.IMSI, report.MSISDN, report.Internet, report.IMS)
}
