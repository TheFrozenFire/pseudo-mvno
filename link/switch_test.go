package link

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

func TestSwitchKeepsEachLinkSeparate(t *testing.T) {
	sw := NewSwitch()
	defer sw.Close()

	first, err := sw.Dial(Params{})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := sw.Dial(Params{Latency: 40 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()

	homeA := acceptSwitch(t, sw)
	homeB := acceptSwitch(t, sw)
	defer homeA.Close()
	defer homeB.Close()

	if _, err := first.Write([]byte("from-a")); err != nil {
		t.Fatal(err)
	}
	if got := string(readN(t, homeA, 6)); got != "from-a" {
		t.Fatalf("first link read %q", got)
	}
	if err := homeB.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 6)
	n, err := homeB.Read(buf)
	if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("second link read %q (%d bytes), err %v", buf[:n], n, err)
	}
}

func TestSwitchCloseUnblocksAccept(t *testing.T) {
	sw := NewSwitch()
	done := make(chan error, 1)
	go func() {
		_, err := sw.Accept()
		done <- err
	}()
	if err := sw.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Accept returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Accept did not return after Close")
	}
	if _, err := sw.Dial(Params{}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Dial after Close returned %v", err)
	}
}

func acceptSwitch(t *testing.T, sw *Switch) net.Conn {
	t.Helper()
	done := make(chan net.Conn, 1)
	errc := make(chan error, 1)
	go func() {
		c, err := sw.Accept()
		if err != nil {
			errc <- err
			return
		}
		done <- c
	}()
	select {
	case c := <-done:
		return c
	case err := <-errc:
		t.Fatal(err)
	case <-time.After(2 * time.Second):
		t.Fatal("Accept did not return")
	}
	return nil
}
