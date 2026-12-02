package testbed

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/TheFrozenFire/pseudo-mvno/smdp"
)

func TestRunInstallsTheProfileThenAttaches(t *testing.T) {
	for _, tc := range []struct {
		name    string
		latency time.Duration
	}{
		{name: "immediate"},
		{name: "latency", latency: 10 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			report, err := Run(ctx, Config{Latency: tc.latency})
			if err != nil {
				t.Fatal(err)
			}
			if report.ICCID != iccid || report.IMSI != imsi || !report.Recorded {
				t.Fatalf("profile %+v", report)
			}
			if !errors.Is(report.SecondDownload, smdp.ErrAlreadyDownloaded) {
				t.Fatalf("second download: %v", report.SecondDownload)
			}
			if report.MSISDN != msisdn || report.Location != towerHost {
				t.Fatalf("attach msisdn %s location %s", report.MSISDN, report.Location)
			}
			if len(report.handsetKey) == 0 || !bytes.Equal(report.handsetKey, report.towerKey) {
				t.Fatal("session keys differ")
			}
			if !report.Internet.Equal(net.IPv4(10, 8, 0, 2)) || !report.IMS.Equal(net.IPv4(10, 8, 1, 2)) {
				t.Fatalf("bearers %s %s", report.Internet, report.IMS)
			}
		})
	}
}
