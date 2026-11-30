package link

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func readN(t *testing.T, c net.Conn, n int) []byte {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	return buf
}

func TestPipeDeliversBytesInOrderOnBothDirections(t *testing.T) {
	a, b := Pipe(Params{})
	defer a.Close()
	defer b.Close()

	if _, err := a.Write([]byte("left")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte("right")); err != nil {
		t.Fatal(err)
	}
	if got := string(readN(t, b, 4)); got != "left" {
		t.Fatalf("b read %q", got)
	}
	if got := string(readN(t, a, 5)); got != "right" {
		t.Fatalf("a read %q", got)
	}
}

func TestPipeDelaysDelivery(t *testing.T) {
	const latency = 40 * time.Millisecond
	a, b := Pipe(Params{Latency: latency})
	defer a.Close()
	defer b.Close()

	start := time.Now()
	if _, err := a.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if got := string(readN(t, b, 4)); got != "ping" {
		t.Fatalf("read %q", got)
	}
	if elapsed := time.Since(start); elapsed < latency-10*time.Millisecond {
		t.Fatalf("delivered in %s, latency is %s", elapsed, latency)
	}
}

func TestPipeDropLeavesAHoleAndLaterSegmentsArrive(t *testing.T) {
	a, b := Pipe(Params{Disposition: func(seq int) Disposition {
		if seq == 1 {
			return Disposition{Drop: true}
		}
		return Disposition{}
	}})
	defer a.Close()
	defer b.Close()

	for _, s := range []string{"aa", "bb", "cc"} {
		if _, err := a.Write([]byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	if got := string(readN(t, b, 4)); got != "aacc" {
		t.Fatalf("read %q", got)
	}
}

func TestPipeReordersSegmentsByDelay(t *testing.T) {
	a, b := Pipe(Params{Disposition: func(seq int) Disposition {
		if seq == 0 {
			return Disposition{Delay: 80 * time.Millisecond}
		}
		return Disposition{}
	}})
	defer a.Close()
	defer b.Close()

	if _, err := a.Write([]byte("AAAA")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Write([]byte("BBBB")); err != nil {
		t.Fatal(err)
	}
	if got := string(readN(t, b, 4)); got != "BBBB" {
		t.Fatalf("first read %q", got)
	}
	if got := string(readN(t, b, 4)); got != "AAAA" {
		t.Fatalf("second read %q", got)
	}
}

func TestCloseUnblocksRead(t *testing.T) {
	a, b := Pipe(Params{})
	defer b.Close()

	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 1)
		_, err := b.Read(buf)
		done <- err
	}()
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("read returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("read did not return after close")
	}
	if _, err := a.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write after close returned %v", err)
	}
}

func TestListenAcceptsTheConnOnce(t *testing.T) {
	a, b := Pipe(Params{})
	defer a.Close()
	defer b.Close()

	ln := Listen(b)
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if c != b {
		t.Fatal("Accept returned a different connection")
	}
	done := make(chan error, 1)
	go func() {
		_, err := ln.Accept()
		done <- err
	}()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("second Accept returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Accept did not return after Close")
	}
}
