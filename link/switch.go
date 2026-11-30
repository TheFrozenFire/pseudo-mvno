package link

import (
	"net"
	"sync"
)

// Switch is a listener that opens a separate simulated link for each Dial.
// The home service accepts every link.
type Switch struct {
	mu      sync.Mutex
	pending []net.Conn
	closed  bool
	wake    chan struct{}
	once    sync.Once
}

// NewSwitch returns a listener with no links yet.
func NewSwitch() *Switch {
	return &Switch{wake: make(chan struct{}, 1)}
}

// Dial opens one link. The returned conn is the caller's end. The other end
// is accepted from the switch. p applies only to this link.
func (s *Switch) Dial(p Params) (net.Conn, error) {
	client, server := Pipe(p)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		_ = client.Close()
		_ = server.Close()
		return nil, net.ErrClosed
	}
	s.pending = append(s.pending, server)
	s.notify()
	return client, nil
}

// Accept implements net.Listener.
func (s *Switch) Accept() (net.Conn, error) {
	for {
		s.mu.Lock()
		if len(s.pending) > 0 {
			c := s.pending[0]
			s.pending = s.pending[1:]
			s.mu.Unlock()
			return c, nil
		}
		if s.closed {
			s.mu.Unlock()
			return nil, net.ErrClosed
		}
		s.mu.Unlock()
		<-s.wake
	}
}

// Close unblocks Accept. Links already accepted stay open.
func (s *Switch) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	pending := s.pending
	s.pending = nil
	s.mu.Unlock()
	s.once.Do(func() { close(s.wake) })
	for _, c := range pending {
		_ = c.Close()
	}
	return nil
}

// Addr implements net.Listener.
func (s *Switch) Addr() net.Addr { return pipeAddr{side: "switch"} }

func (s *Switch) notify() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}
