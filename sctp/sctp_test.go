package sctp

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/TheFrozenFire/pseudo-mvno/link"
)

func TestChecksumUsesLittleEndianCRC32C(t *testing.T) {
	if crc32.Checksum([]byte("123456789"), crcTable) != 0xE3069283 {
		t.Fatal("CRC-32C polynomial does not match Castagnoli")
	}
	pkt := make([]byte, 16)
	binary.BigEndian.PutUint16(pkt[0:2], 3868)
	binary.BigEndian.PutUint16(pkt[2:4], 3868)
	pkt[12] = chunkInit
	binary.BigEndian.PutUint16(pkt[14:16], 4)
	sum := crc32c(pkt)
	putChecksum(pkt)
	if binary.LittleEndian.Uint32(pkt[8:12]) != sum {
		t.Fatalf("checksum %08x, crc32c %08x", binary.LittleEndian.Uint32(pkt[8:12]), sum)
	}
	if !validChecksum(pkt) {
		t.Fatal("round trip rejected the packet")
	}
	pkt[15] ^= 0xff
	if validChecksum(pkt) {
		t.Fatal("a flipped byte still verified")
	}
}

func TestAssociationExchangesBytes(t *testing.T) {
	client, server, ln := establish(t, link.Params{})
	defer closeAssoc(client, server, ln)

	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if got := readFull(t, server, 4); string(got) != "ping" {
		t.Fatalf("server read %q", got)
	}
	if _, err := server.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	if got := readFull(t, client, 4); string(got) != "pong" {
		t.Fatalf("client read %q", got)
	}
}

func TestAssociationRetransmitsALostInit(t *testing.T) {
	serverPC, clientPC := link.PacketPipe(link.Params{})
	client, server, ln := establishOn(t, &dropOnce{PacketConn: clientPC, typ: chunkInit}, serverPC)
	defer closeAssoc(client, server, ln)
	if _, err := client.Write([]byte("up")); err != nil {
		t.Fatal(err)
	}
	if got := readFull(t, server, 2); string(got) != "up" {
		t.Fatalf("read %q", got)
	}
}

func TestAssociationRetransmitsALostDataChunk(t *testing.T) {
	serverPC, clientPC := link.PacketPipe(link.Params{})
	client, server, ln := establishOn(t, &dropOnce{PacketConn: clientPC, typ: chunkData}, serverPC)
	defer closeAssoc(client, server, ln)
	if _, err := client.Write([]byte("recover")); err != nil {
		t.Fatal(err)
	}
	if got := readFull(t, server, len("recover")); string(got) != "recover" {
		t.Fatalf("read %q", got)
	}
}

func TestRejectedCookieDoesNotEstablish(t *testing.T) {
	serverPC, clientPC := link.PacketPipe(link.Params{})
	ln, err := Listen(serverPC)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err = Dial(ctx, &corruptCookie{PacketConn: clientPC}, serverPC.LocalAddr())
	if err == nil {
		t.Fatal("dial established after a bad cookie")
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	<-done
	select {
	case c := <-accepted:
		c.Close()
		t.Fatal("listener accepted an association")
	default:
	}
}

func TestCloseEndsThePeerRead(t *testing.T) {
	client, server, ln := establish(t, link.Params{})
	defer ln.Close()
	defer server.Close()

	done := make(chan error, 1)
	go func() {
		_, err := server.Read(make([]byte, 1))
		done <- err
	}()
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != io.EOF {
			t.Fatalf("read err %v", err)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("peer read did not return")
	}
}

func TestSimultaneousCloseReturns(t *testing.T) {
	client, server, ln := establish(t, link.Params{})
	defer ln.Close()
	errc := make(chan error, 2)
	go func() { errc <- client.Close() }()
	go func() { errc <- server.Close() }()
	timeout := time.After(1500 * time.Millisecond)
	for i := 0; i < 2; i++ {
		select {
		case err := <-errc:
			if err != nil {
				t.Fatal(err)
			}
		case <-timeout:
			t.Fatal("close did not return")
		}
	}
}

func TestMessageLargerThanThePathMTUIsReassembled(t *testing.T) {
	client, server, ln := establish(t, link.Params{})
	defer closeAssoc(client, server, ln)
	want := bytes.Repeat([]byte("abc"), 2000)
	if _, err := client.Write(want); err != nil {
		t.Fatal(err)
	}
	got := readFull(t, server, len(want))
	if !bytes.Equal(got, want) {
		t.Fatalf("reassembled %d bytes", len(got))
	}
}

func TestDataIsDeliveredInTSNOrder(t *testing.T) {
	serverPC, clientPC := link.PacketPipe(link.Params{})
	re := &reorderData{PacketConn: serverPC}
	client, server, ln := establishOn(t, clientPC, re)
	defer closeAssoc(client, server, ln)

	want := bytes.Repeat([]byte{0x5a}, maxPayload*2+10)
	if _, err := client.Write(want); err != nil {
		t.Fatal(err)
	}
	got := readFull(t, server, len(want))
	if !bytes.Equal(got, want) {
		t.Fatal("reordered delivery changed the byte stream")
	}
	if !re.sawReorder() {
		t.Fatal("the test did not deliver a later TSN first")
	}
}

func TestDataChunkUsesDiameterPPID(t *testing.T) {
	serverPC, clientPC := link.PacketPipe(link.Params{})
	cap := &capturePPID{PacketConn: clientPC}
	client, server, ln := establishOn(t, cap, serverPC)
	defer closeAssoc(client, server, ln)
	if _, err := client.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if got := readFull(t, server, 1); string(got) != "x" {
		t.Fatalf("read %q", got)
	}
	if !cap.saw || cap.ppid != ppidDiameter {
		t.Fatalf("ppid %d, saw %v", cap.ppid, cap.saw)
	}
}

func TestTwoAssociationsShareAListener(t *testing.T) {
	sw := link.NewPacketSwitch()
	ln, err := Listen(sw)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	dial := func() *Conn {
		t.Helper()
		pc, err := sw.Dial(link.Params{})
		if err != nil {
			t.Fatal(err)
		}
		c, err := Dial(ctx, pc, sw.LocalAddr())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	left := dial()
	right := dial()
	defer left.Close()
	defer right.Close()

	a, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	b, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	defer b.Close()

	if _, err := left.Write([]byte("L")); err != nil {
		t.Fatal(err)
	}
	if _, err := right.Write([]byte("R")); err != nil {
		t.Fatal(err)
	}
	gotA := readFull(t, a, 1)
	gotB := readFull(t, b, 1)
	if string(gotA)+string(gotB) != "LR" && string(gotA)+string(gotB) != "RL" {
		t.Fatalf("accepted %q %q", gotA, gotB)
	}
}

func establish(t *testing.T, p link.Params) (*Conn, *Conn, *Listener) {
	t.Helper()
	serverPC, clientPC := link.PacketPipe(p)
	return establishOn(t, clientPC, serverPC)
}

func establishOn(t *testing.T, clientPC, serverPC net.PacketConn) (*Conn, *Conn, *Listener) {
	t.Helper()
	ln, err := Listen(serverPC)
	if err != nil {
		t.Fatal(err)
	}
	acc := make(chan *Conn, 1)
	errc := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			errc <- err
			return
		}
		acc <- c.(*Conn)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	client, err := Dial(ctx, clientPC, serverPC.LocalAddr())
	if err != nil {
		ln.Close()
		t.Fatalf("Dial: %v", err)
	}
	select {
	case server := <-acc:
		return client, server, ln
	case err := <-errc:
		client.Close()
		ln.Close()
		t.Fatal(err)
	case <-time.After(3 * time.Second):
		client.Close()
		ln.Close()
		t.Fatal("Accept did not return")
	}
	return nil, nil, nil
}

func closeAssoc(client, server *Conn, ln *Listener) {
	if client != nil {
		_ = client.Close()
	}
	if server != nil {
		_ = server.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
}

func readFull(t *testing.T, c net.Conn, n int) []byte {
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

type dropOnce struct {
	net.PacketConn
	typ  byte
	mu   sync.Mutex
	used bool
}

func (d *dropOnce) WriteTo(p []byte, addr net.Addr) (int, error) {
	d.mu.Lock()
	drop := !d.used && len(p) > 12 && p[12] == d.typ
	if drop {
		d.used = true
	}
	d.mu.Unlock()
	if drop {
		return len(p), nil
	}
	return d.PacketConn.WriteTo(p, addr)
}

type corruptCookie struct{ net.PacketConn }

func (c *corruptCookie) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) > 16 && p[12] == chunkCookieEcho {
		q := append([]byte(nil), p...)
		q[16] ^= 0xff
		putChecksum(q)
		return c.PacketConn.WriteTo(q, addr)
	}
	return c.PacketConn.WriteTo(p, addr)
}

type reorderData struct {
	net.PacketConn
	mu        sync.Mutex
	held      []byte
	heldFrom  net.Addr
	phase     int
	reordered bool
}

func (r *reorderData) ReadFrom(p []byte) (int, net.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.phase == 2 && r.held != nil {
		n := copy(p, r.held)
		from := r.heldFrom
		r.held = nil
		r.phase = 3
		return n, from, nil
	}
	for {
		r.mu.Unlock()
		buf := make([]byte, 65535)
		n, addr, err := r.PacketConn.ReadFrom(buf)
		r.mu.Lock()
		if err != nil {
			return 0, nil, err
		}
		pkt := buf[:n]
		data := len(pkt) > 12 && pkt[12] == chunkData
		if data && r.phase == 0 {
			r.held = append([]byte(nil), pkt...)
			r.heldFrom = addr
			r.phase = 1
			continue
		}
		if data && r.phase == 1 {
			r.phase = 2
			r.reordered = true
			return copy(p, pkt), addr, nil
		}
		return copy(p, pkt), addr, nil
	}
}

func (r *reorderData) sawReorder() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reordered
}

type capturePPID struct {
	net.PacketConn
	mu   sync.Mutex
	ppid uint32
	saw  bool
}

func (c *capturePPID) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) >= 28 && p[12] == chunkData {
		c.mu.Lock()
		if !c.saw {
			c.ppid = binary.BigEndian.Uint32(p[24:28])
			c.saw = true
		}
		c.mu.Unlock()
	}
	return c.PacketConn.WriteTo(p, addr)
}
