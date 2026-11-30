package link

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestWrapDelaysDropAndReorder(t *testing.T) {
	t.Run("delay", func(t *testing.T) {
		left, right := wrapPair(t, Params{Latency: 40 * time.Millisecond})
		start := time.Now()
		if _, err := left.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		if got := string(readN(t, right, 4)); got != "ping" {
			t.Fatalf("read %q", got)
		}
		if elapsed := time.Since(start); elapsed < 30*time.Millisecond {
			t.Fatalf("delivered in %s", elapsed)
		}
	})

	t.Run("drop", func(t *testing.T) {
		left, right := wrapPair(t, Params{Disposition: func(seq int) Disposition {
			if seq == 1 {
				return Disposition{Drop: true}
			}
			return Disposition{}
		}})
		for _, s := range []string{"aa", "bb", "cc"} {
			if _, err := left.Write([]byte(s)); err != nil {
				t.Fatal(err)
			}
		}
		if got := string(readN(t, right, 4)); got != "aacc" {
			t.Fatalf("read %q", got)
		}
	})

	t.Run("reorder", func(t *testing.T) {
		left, right := wrapPair(t, Params{Disposition: func(seq int) Disposition {
			if seq == 0 {
				return Disposition{Delay: 80 * time.Millisecond}
			}
			return Disposition{}
		}})
		if _, err := left.Write([]byte("AAAA")); err != nil {
			t.Fatal(err)
		}
		if _, err := left.Write([]byte("BBBB")); err != nil {
			t.Fatal(err)
		}
		if got := string(readN(t, right, 4)); got != "BBBB" {
			t.Fatalf("first read %q", got)
		}
		if got := string(readN(t, right, 4)); got != "AAAA" {
			t.Fatalf("second read %q", got)
		}
	})
}

func TestWrapCloseUnblocksRead(t *testing.T) {
	left, right := wrapPair(t, Params{})
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 1)
		_, err := right.Read(buf)
		done <- err
	}()
	if err := left.Close(); err != nil {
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
	if _, err := left.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write after close returned %v", err)
	}
}

func TestWrapTCPDeliversBothWays(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- c
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var server net.Conn
	select {
	case server = <-accepted:
	case err := <-acceptErr:
		t.Fatal(err)
	}
	left := Wrap(client, Params{})
	right := Wrap(server, Params{})
	defer left.Close()
	defer right.Close()

	if _, err := left.Write([]byte("left")); err != nil {
		t.Fatal(err)
	}
	if _, err := right.Write([]byte("right")); err != nil {
		t.Fatal(err)
	}
	if got := string(readN(t, right, 4)); got != "left" {
		t.Fatalf("server read %q", got)
	}
	if got := string(readN(t, left, 5)); got != "right" {
		t.Fatalf("client read %q", got)
	}
}

func wrapPair(t *testing.T, p Params) (net.Conn, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	left := Wrap(a, p)
	right := Wrap(b, p)
	t.Cleanup(func() {
		left.Close()
		right.Close()
	})
	return left, right
}
