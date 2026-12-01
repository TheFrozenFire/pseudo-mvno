package link

import (
	"fmt"
	"net"
	"os"
	"sync"
	"time"
)

// PacketPipe returns the two ends of a datagram link.
//
// Each WriteTo is one datagram. ReadFrom returns that datagram. A dropped
// datagram is accepted by WriteTo and never arrives. Latency and extra delay
// hold the datagram until its ready time; WriteTo itself does not wait.
//
// Close stops this end. The peer's ReadFrom stays open, as it would on a
// UDP socket when the other process exits. Queued datagrams already written
// can still be read.
func PacketPipe(p Params) (net.PacketConn, net.PacketConn) {
	aIn, bIn := newDgramQ(), newDgramQ()
	a := &dgramConn{local: linkAddr{name: "a"}, in: aIn, out: bIn, params: p}
	b := &dgramConn{local: linkAddr{name: "b"}, in: bIn, out: aIn, params: p}
	return a, b
}

// WrapPacket applies p to each datagram written to pc.
//
// The disposition runs on WriteTo. A delay is waited in the background, so
// WriteTo returns before the datagram is sent. ReadFrom is not delayed:
// the sender's wrap is the delay for that direction.
func WrapPacket(pc net.PacketConn, p Params) net.PacketConn {
	return &wrappedPkt{pc: pc, params: p}
}

// PacketSwitch is a datagram demultiplexer. Dial returns a client
// PacketConn. The switch itself is the PacketConn a listener reads.
// Datagrams are separated by the client address.
type PacketSwitch struct {
	mu       sync.Mutex
	local    linkAddr
	inbound  *dgramQ
	peers    map[string]*switchPeer
	next     int
	closed   bool
	deadline time.Time
}

// NewPacketSwitch returns a switch with no clients.
func NewPacketSwitch() *PacketSwitch {
	return &PacketSwitch{
		local:   linkAddr{name: "switch"},
		inbound: newDgramQ(),
		peers:   make(map[string]*switchPeer),
	}
}

// Dial opens one client. p applies to both directions of that client's datagrams.
func (s *PacketSwitch) Dial(p Params) (net.PacketConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, net.ErrClosed
	}
	s.next++
	peer := &switchPeer{
		local:   linkAddr{name: fmt.Sprintf("c%d", s.next)},
		inbound: newDgramQ(),
		params:  p,
	}
	s.peers[peer.local.String()] = peer
	return &switchClient{sw: s, peer: peer}, nil
}

// ReadFrom implements net.PacketConn for the listener side.
func (s *PacketSwitch) ReadFrom(p []byte) (int, net.Addr, error) {
	return s.inbound.readFrom(p)
}

// WriteTo delivers one datagram to the client identified by addr.
func (s *PacketSwitch) WriteTo(p []byte, addr net.Addr) (int, error) {
	if addr == nil {
		return 0, fmt.Errorf("link: missing address")
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return 0, net.ErrClosed
	}
	if dl := s.deadline; !dl.IsZero() && !time.Now().Before(dl) {
		s.mu.Unlock()
		return 0, os.ErrDeadlineExceeded
	}
	peer := s.peers[addr.String()]
	s.mu.Unlock()
	if peer == nil {
		return 0, fmt.Errorf("link: unknown address %s", addr)
	}
	return peer.deliver(s.local, p)
}

// Close unblocks ReadFrom and every client ReadFrom.
func (s *PacketSwitch) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	peers := s.peers
	s.peers = nil
	s.mu.Unlock()
	s.inbound.close()
	for _, peer := range peers {
		peer.inbound.close()
	}
	return nil
}

// LocalAddr implements net.PacketConn.
func (s *PacketSwitch) LocalAddr() net.Addr { return s.local }

// SetDeadline implements net.PacketConn.
func (s *PacketSwitch) SetDeadline(t time.Time) error {
	if err := s.SetReadDeadline(t); err != nil {
		return err
	}
	return s.SetWriteDeadline(t)
}

// SetReadDeadline implements net.PacketConn.
func (s *PacketSwitch) SetReadDeadline(t time.Time) error {
	s.inbound.setDeadline(t)
	return nil
}

// SetWriteDeadline implements net.PacketConn.
func (s *PacketSwitch) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	s.deadline = t
	s.mu.Unlock()
	return nil
}

type linkAddr struct{ name string }

func (a linkAddr) Network() string { return "link" }
func (a linkAddr) String() string  { return a.name }

type dgram struct {
	readyAt time.Time
	seq     int
	data    []byte
	from    net.Addr
}

type dgramQ struct {
	mu       sync.Mutex
	pending  []dgram
	ready    []dgram
	closed   bool
	deadline time.Time
	wake     chan struct{}
}

func newDgramQ() *dgramQ {
	return &dgramQ{wake: make(chan struct{}, 1)}
}

func (q *dgramQ) notify() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

func (q *dgramQ) setDeadline(t time.Time) {
	q.mu.Lock()
	q.deadline = t
	q.mu.Unlock()
	q.notify()
}

func (q *dgramQ) close() {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	q.notify()
}

func (q *dgramQ) enqueue(seq int, readyAt time.Time, from net.Addr, p []byte) error {
	data := make([]byte, len(p))
	copy(data, p)
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return net.ErrClosed
	}
	q.pending = append(q.pending, dgram{readyAt: readyAt, seq: seq, data: data, from: from})
	for i := len(q.pending) - 1; i > 0; i-- {
		earlier := q.pending[i-1]
		cur := q.pending[i]
		if cur.readyAt.Before(earlier.readyAt) || (cur.readyAt.Equal(earlier.readyAt) && cur.seq < earlier.seq) {
			q.pending[i-1], q.pending[i] = cur, earlier
			continue
		}
		break
	}
	q.notify()
	return nil
}

func (q *dgramQ) readFrom(p []byte) (int, net.Addr, error) {
	for {
		q.mu.Lock()
		q.promoteLocked(time.Now())
		if len(q.ready) > 0 {
			d := q.ready[0]
			q.ready = q.ready[1:]
			q.mu.Unlock()
			n := copy(p, d.data)
			if n < len(d.data) {
				return n, d.from, fmt.Errorf("link: datagram of %d bytes exceeds the buffer", len(d.data))
			}
			return n, d.from, nil
		}
		if q.closed && len(q.pending) == 0 {
			q.mu.Unlock()
			return 0, nil, net.ErrClosed
		}
		wait, expired := q.waitLocked(time.Now())
		q.mu.Unlock()
		if expired {
			return 0, nil, os.ErrDeadlineExceeded
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-q.wake:
		}
		timer.Stop()
	}
}

func (q *dgramQ) promoteLocked(now time.Time) {
	for len(q.pending) > 0 && !q.pending[0].readyAt.After(now) {
		q.ready = append(q.ready, q.pending[0])
		q.pending = q.pending[1:]
	}
}

func (q *dgramQ) waitLocked(now time.Time) (time.Duration, bool) {
	var wait time.Duration
	hasWait := false
	if len(q.pending) > 0 {
		wait = q.pending[0].readyAt.Sub(now)
		if wait < 0 {
			wait = 0
		}
		hasWait = true
	}
	if !q.deadline.IsZero() {
		until := q.deadline.Sub(now)
		if until <= 0 {
			return 0, true
		}
		if !hasWait || until < wait {
			return until, false
		}
	}
	if !hasWait {
		return time.Hour, false
	}
	return wait, false
}

type dgramConn struct {
	local     linkAddr
	in, out   *dgramQ
	params    Params
	mu        sync.Mutex
	seq       int
	wdeadline time.Time
	closed    bool
}

func (c *dgramConn) ReadFrom(p []byte) (int, net.Addr, error) { return c.in.readFrom(p) }

func (c *dgramConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	if dl := c.wdeadline; !dl.IsZero() && !time.Now().Before(dl) {
		c.mu.Unlock()
		return 0, os.ErrDeadlineExceeded
	}
	seq := c.seq
	c.seq++
	c.mu.Unlock()
	drop, ready := segmentReady(c.params, seq, time.Now())
	if drop {
		return len(p), nil
	}
	if err := c.out.enqueue(seq, ready, c.local, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *dgramConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.in.close()
	return nil
}

func (c *dgramConn) LocalAddr() net.Addr { return c.local }

func (c *dgramConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *dgramConn) SetReadDeadline(t time.Time) error {
	c.in.setDeadline(t)
	return nil
}

func (c *dgramConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.wdeadline = t
	c.mu.Unlock()
	return nil
}

type switchPeer struct {
	local   linkAddr
	inbound *dgramQ
	params  Params
	mu      sync.Mutex
	seq     int
}

func (p *switchPeer) deliver(from net.Addr, b []byte) (int, error) {
	p.mu.Lock()
	seq := p.seq
	p.seq++
	p.mu.Unlock()
	drop, ready := segmentReady(p.params, seq, time.Now())
	if drop {
		return len(b), nil
	}
	if err := p.inbound.enqueue(seq, ready, from, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

type switchClient struct {
	sw        *PacketSwitch
	peer      *switchPeer
	mu        sync.Mutex
	seq       int
	wdeadline time.Time
	closed    bool
}

func (c *switchClient) ReadFrom(p []byte) (int, net.Addr, error) {
	return c.peer.inbound.readFrom(p)
}

func (c *switchClient) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, net.ErrClosed
	}
	if dl := c.wdeadline; !dl.IsZero() && !time.Now().Before(dl) {
		c.mu.Unlock()
		return 0, os.ErrDeadlineExceeded
	}
	seq := c.seq
	c.seq++
	c.mu.Unlock()
	if c.sw.inboundClosed() {
		return 0, net.ErrClosed
	}
	drop, ready := segmentReady(c.peer.params, seq, time.Now())
	if drop {
		return len(p), nil
	}
	if err := c.sw.inbound.enqueue(seq, ready, c.peer.local, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *PacketSwitch) inboundClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (c *switchClient) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.peer.inbound.close()
	return nil
}

func (c *switchClient) LocalAddr() net.Addr { return c.peer.local }

func (c *switchClient) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *switchClient) SetReadDeadline(t time.Time) error {
	c.peer.inbound.setDeadline(t)
	return nil
}

func (c *switchClient) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.wdeadline = t
	c.mu.Unlock()
	return nil
}

type wrappedPkt struct {
	pc     net.PacketConn
	params Params
	mu     sync.Mutex
	seq    int
}

func (w *wrappedPkt) ReadFrom(p []byte) (int, net.Addr, error) { return w.pc.ReadFrom(p) }

func (w *wrappedPkt) WriteTo(p []byte, addr net.Addr) (int, error) {
	w.mu.Lock()
	seq := w.seq
	w.seq++
	w.mu.Unlock()
	drop, ready := segmentReady(w.params, seq, time.Now())
	if drop {
		return len(p), nil
	}
	buf := make([]byte, len(p))
	copy(buf, p)
	delay := time.Until(ready)
	if delay <= 0 {
		return w.pc.WriteTo(buf, addr)
	}
	time.AfterFunc(delay, func() {
		_, _ = w.pc.WriteTo(buf, addr)
	})
	return len(p), nil
}

func (w *wrappedPkt) Close() error                       { return w.pc.Close() }
func (w *wrappedPkt) LocalAddr() net.Addr                { return w.pc.LocalAddr() }
func (w *wrappedPkt) SetDeadline(t time.Time) error      { return w.pc.SetDeadline(t) }
func (w *wrappedPkt) SetReadDeadline(t time.Time) error  { return w.pc.SetReadDeadline(t) }
func (w *wrappedPkt) SetWriteDeadline(t time.Time) error { return w.pc.SetWriteDeadline(t) }
