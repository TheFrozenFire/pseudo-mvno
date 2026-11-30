// Package link is a bidirectional byte pipe whose writes can be delayed,
// dropped, or reordered.
//
// Each Write is one segment. A segment is delivered to the peer after
// Params.Latency plus any extra delay, in arrival order. A dropped segment
// is accepted by Write and never arrives, so the peer's byte stream has a
// hole where that segment was. The pipe does not retransmit.
package link

import (
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// Disposition is what happens to one write.
type Disposition struct {
	// Drop accepts the write and never delivers it.
	Drop bool
	// Delay is added to Params.Latency before the segment is delivered.
	Delay time.Duration
}

// Params controls both directions of a pipe.
type Params struct {
	// Latency is the base delay applied to every delivered segment.
	Latency time.Duration
	// Disposition is called for each Write, with a per-direction sequence
	// number starting at 0. A nil Disposition delivers every write.
	Disposition func(seq int) Disposition
}

// Pipe returns the two ends of a simulated link.
func Pipe(p Params) (net.Conn, net.Conn) {
	aIn, bIn := newQueue(), newQueue()
	a := &conn{local: pipeAddr{"a"}, remote: pipeAddr{"b"}, in: aIn, out: bIn, params: p}
	b := &conn{local: pipeAddr{"b"}, remote: pipeAddr{"a"}, in: bIn, out: aIn, params: p}
	return a, b
}

type pipeAddr struct{ side string }

func (a pipeAddr) Network() string { return "link" }
func (a pipeAddr) String() string  { return a.side }

type segment struct {
	readyAt time.Time
	seq     int
	data    []byte
}

type queue struct {
	mu       sync.Mutex
	pending  []segment
	ready    []byte
	closed   bool
	deadline time.Time
	wake     chan struct{}
}

func newQueue() *queue {
	return &queue{wake: make(chan struct{}, 1)}
}

func (q *queue) notify() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

type conn struct {
	local, remote pipeAddr
	in, out       *queue
	params        Params

	wmu       sync.Mutex
	seq       int
	wdeadline time.Time
}

func (c *conn) LocalAddr() net.Addr  { return c.local }
func (c *conn) RemoteAddr() net.Addr { return c.remote }

func (c *conn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if dl := c.wdeadline; !dl.IsZero() && !time.Now().Before(dl) {
		return 0, os.ErrDeadlineExceeded
	}
	seq := c.seq
	var d Disposition
	if c.params.Disposition != nil {
		d = c.params.Disposition(seq)
	}
	if d.Drop {
		c.seq++
		return len(p), nil
	}
	delay := c.params.Latency
	if d.Delay > 0 {
		delay += d.Delay
	}
	if err := c.out.enqueue(seq, time.Now().Add(delay), p); err != nil {
		return 0, err
	}
	c.seq++
	return len(p), nil
}

func (q *queue) enqueue(seq int, readyAt time.Time, p []byte) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return net.ErrClosed
	}
	data := make([]byte, len(p))
	copy(data, p)
	q.pending = append(q.pending, segment{readyAt: readyAt, seq: seq, data: data})
	// Arrival order is ready time, then send order.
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

func (c *conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return c.in.read(p)
}

func (q *queue) read(p []byte) (int, error) {
	for {
		q.mu.Lock()
		q.promoteLocked(time.Now())
		if len(q.ready) > 0 {
			n := copy(p, q.ready)
			q.ready = q.ready[n:]
			q.mu.Unlock()
			return n, nil
		}
		if q.closed && len(q.pending) == 0 {
			q.mu.Unlock()
			return 0, io.EOF
		}
		wait, expired := q.waitLocked(time.Now())
		q.mu.Unlock()
		if expired {
			return 0, os.ErrDeadlineExceeded
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-q.wake:
		}
		timer.Stop()
	}
}

// waitLocked reports how long the reader should sleep. expired is set when
// the read deadline has already passed.
func (q *queue) waitLocked(now time.Time) (time.Duration, bool) {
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
		// Block until a write, a close, or a deadline change wakes the reader.
		return time.Hour, false
	}
	return wait, false
}

func (q *queue) promoteLocked(now time.Time) {
	for len(q.pending) > 0 && !q.pending[0].readyAt.After(now) {
		q.ready = append(q.ready, q.pending[0].data...)
		q.pending = q.pending[1:]
	}
}

func (c *conn) Close() error {
	c.in.close()
	c.out.close()
	return nil
}

func (q *queue) close() {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	q.notify()
}

func (c *conn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *conn) SetReadDeadline(t time.Time) error {
	c.in.mu.Lock()
	c.in.deadline = t
	c.in.mu.Unlock()
	c.in.notify()
	return nil
}

func (c *conn) SetWriteDeadline(t time.Time) error {
	c.wmu.Lock()
	c.wdeadline = t
	c.wmu.Unlock()
	return nil
}
