package link

import (
	"bytes"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

func readDgram(t *testing.T, pc net.PacketConn) ([]byte, net.Addr) {
	t.Helper()
	if err := pc.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, addr, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n], addr
}

func TestPacketPipeDeliversEachWriteAsOneDatagram(t *testing.T) {
	a, b := PacketPipe(Params{})
	defer a.Close()
	defer b.Close()

	if _, err := a.WriteTo([]byte("one"), b.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if _, err := a.WriteTo([]byte("two"), b.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	first, _ := readDgram(t, b)
	second, _ := readDgram(t, b)
	if string(first) != "one" || string(second) != "two" {
		t.Fatalf("datagrams %q %q", first, second)
	}
}

func TestPacketPipeDropSkipsThatDatagram(t *testing.T) {
	a, b := PacketPipe(Params{Disposition: func(seq int) Disposition {
		if seq == 1 {
			return Disposition{Drop: true}
		}
		return Disposition{}
	}})
	defer a.Close()
	defer b.Close()

	for _, s := range []string{"aa", "bb", "cc"} {
		if _, err := a.WriteTo([]byte(s), nil); err != nil {
			t.Fatal(err)
		}
	}
	first, _ := readDgram(t, b)
	second, _ := readDgram(t, b)
	if string(first) != "aa" || string(second) != "cc" {
		t.Fatalf("datagrams %q %q", first, second)
	}
	if err := b.SetReadDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	_, _, err := b.ReadFrom(buf)
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("third read err %v", err)
	}
}

func TestPacketPipeDelayReordersDatagrams(t *testing.T) {
	a, b := PacketPipe(Params{Disposition: func(seq int) Disposition {
		if seq == 0 {
			return Disposition{Delay: 80 * time.Millisecond}
		}
		return Disposition{}
	}})
	defer a.Close()
	defer b.Close()

	if _, err := a.WriteTo([]byte("late"), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := a.WriteTo([]byte("early"), nil); err != nil {
		t.Fatal(err)
	}
	first, _ := readDgram(t, b)
	second, _ := readDgram(t, b)
	if string(first) != "early" || string(second) != "late" {
		t.Fatalf("datagrams %q %q", first, second)
	}
}

func TestPacketSwitchSeparatesClients(t *testing.T) {
	sw := NewPacketSwitch()
	defer sw.Close()
	left, err := sw.Dial(Params{})
	if err != nil {
		t.Fatal(err)
	}
	defer left.Close()
	right, err := sw.Dial(Params{})
	if err != nil {
		t.Fatal(err)
	}
	defer right.Close()

	if _, err := left.WriteTo([]byte("L"), sw.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if _, err := right.WriteTo([]byte("R"), sw.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for i := 0; i < 2; i++ {
		buf, addr := readDgram(t, sw)
		got[addr.String()] = string(buf)
		if _, err := sw.WriteTo([]byte("to-"+string(buf)), addr); err != nil {
			t.Fatal(err)
		}
	}
	if got[left.LocalAddr().String()] != "L" || got[right.LocalAddr().String()] != "R" {
		t.Fatalf("switch read %v", got)
	}
	leftReply, _ := readDgram(t, left)
	rightReply, _ := readDgram(t, right)
	if !bytes.Equal(leftReply, []byte("to-L")) || !bytes.Equal(rightReply, []byte("to-R")) {
		t.Fatalf("replies %q %q", leftReply, rightReply)
	}
}

func TestWrapPacketReturnsBeforeTheDelayElapses(t *testing.T) {
	raw, peer := PacketPipe(Params{})
	defer raw.Close()
	defer peer.Close()
	const delay = 80 * time.Millisecond
	w := WrapPacket(raw, Params{Latency: delay})

	start := time.Now()
	if _, err := w.WriteTo([]byte("ping"), nil); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > delay/2 {
		t.Fatalf("WriteTo blocked for %s", elapsed)
	}
	got, _ := readDgram(t, peer)
	if string(got) != "ping" {
		t.Fatalf("read %q", got)
	}
	if elapsed := time.Since(start); elapsed < delay-15*time.Millisecond {
		t.Fatalf("delivered in %s, delay is %s", elapsed, delay)
	}
}
