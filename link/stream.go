package link

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

// maxSegment is the largest framed write. Diameter messages are at most 16 MiB.
const maxSegment = 16 << 20

const frameHeaderLen = 20

// Wrap carries segments across a reliable byte stream.
//
// Each Write is one frame. The frame records when the segment becomes readable
// and the sender's sequence number, so the receiver can delay and reorder it.
// A dropped segment is not written. The receiver's byte stream has a hole
// there. The stream does not retransmit.
//
// The ready time is the sender's wall clock.
func Wrap(conn net.Conn, p Params) net.Conn {
	s := &stream{raw: conn, params: p, in: newQueue()}
	go s.ingest()
	return s
}

// WrapListener presents ln with each accepted connection passed through Wrap.
func WrapListener(ln net.Listener, p Params) net.Listener {
	return &listener{Listener: ln, params: p}
}

type listener struct {
	net.Listener
	params Params
}

func (l *listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return Wrap(c, l.params), nil
}

type stream struct {
	raw    net.Conn
	params Params
	in     *queue

	wmu       sync.Mutex
	seq       int
	wdeadline time.Time
	closed    bool
}

func (s *stream) LocalAddr() net.Addr  { return s.raw.LocalAddr() }
func (s *stream) RemoteAddr() net.Addr { return s.raw.RemoteAddr() }

func (s *stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return s.in.read(p)
}

func (s *stream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(p) > maxSegment {
		return 0, fmt.Errorf("link: segment is %d bytes", len(p))
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if s.closed {
		return 0, net.ErrClosed
	}
	if dl := s.wdeadline; !dl.IsZero() && !time.Now().Before(dl) {
		return 0, os.ErrDeadlineExceeded
	}
	seq := s.seq
	drop, ready := segmentReady(s.params, seq, time.Now())
	s.seq++
	if drop {
		return len(p), nil
	}
	if err := writeFrame(s.raw, seq, ready, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *stream) Close() error {
	s.wmu.Lock()
	s.closed = true
	s.wmu.Unlock()
	err := s.raw.Close()
	s.in.close()
	return err
}

func (s *stream) SetDeadline(t time.Time) error {
	if err := s.SetReadDeadline(t); err != nil {
		return err
	}
	return s.SetWriteDeadline(t)
}

func (s *stream) SetReadDeadline(t time.Time) error {
	s.in.mu.Lock()
	s.in.deadline = t
	s.in.mu.Unlock()
	s.in.notify()
	return nil
}

func (s *stream) SetWriteDeadline(t time.Time) error {
	s.wmu.Lock()
	s.wdeadline = t
	s.wmu.Unlock()
	return s.raw.SetWriteDeadline(t)
}

func (s *stream) ingest() {
	defer s.in.close()
	for {
		seq, ready, payload, err := readFrame(s.raw)
		if err != nil {
			return
		}
		if err := s.in.enqueue(seq, ready, payload); err != nil {
			return
		}
	}
}

func segmentReady(p Params, seq int, now time.Time) (drop bool, ready time.Time) {
	var d Disposition
	if p.Disposition != nil {
		d = p.Disposition(seq)
	}
	if d.Drop {
		return true, time.Time{}
	}
	delay := p.Latency
	if d.Delay > 0 {
		delay += d.Delay
	}
	return false, now.Add(delay)
}

func writeFrame(w io.Writer, seq int, ready time.Time, p []byte) error {
	buf := make([]byte, frameHeaderLen+len(p))
	binary.BigEndian.PutUint64(buf[0:8], uint64(ready.UnixNano()))
	binary.BigEndian.PutUint64(buf[8:16], uint64(seq))
	binary.BigEndian.PutUint32(buf[16:20], uint32(len(p)))
	copy(buf[frameHeaderLen:], p)
	_, err := w.Write(buf)
	return err
}

func readFrame(r io.Reader) (seq int, ready time.Time, data []byte, err error) {
	var hdr [frameHeaderLen]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, time.Time{}, nil, err
	}
	ready = time.Unix(0, int64(binary.BigEndian.Uint64(hdr[0:8])))
	seq = int(binary.BigEndian.Uint64(hdr[8:16]))
	n := binary.BigEndian.Uint32(hdr[16:20])
	if n > maxSegment {
		return 0, time.Time{}, nil, fmt.Errorf("link: segment is %d bytes", n)
	}
	data = make([]byte, n)
	if _, err = io.ReadFull(r, data); err != nil {
		return 0, time.Time{}, nil, err
	}
	return seq, ready, data, nil
}
