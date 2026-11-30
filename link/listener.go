package link

import (
	"net"
	"sync"
)

// Listen presents c as a listener that accepts c once.
// Later Accept calls block until Close.
func Listen(c net.Conn) net.Listener {
	return &acceptOnce{conn: c, done: make(chan struct{})}
}

type acceptOnce struct {
	conn   net.Conn
	done   chan struct{}
	mu     sync.Mutex
	used   bool
	closed bool
	once   sync.Once
}

func (l *acceptOnce) Accept() (net.Conn, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	if !l.used {
		l.used = true
		c := l.conn
		l.mu.Unlock()
		return c, nil
	}
	l.mu.Unlock()
	<-l.done
	return nil, net.ErrClosed
}

func (l *acceptOnce) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	l.mu.Unlock()
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *acceptOnce) Addr() net.Addr {
	if l.conn != nil && l.conn.LocalAddr() != nil {
		return l.conn.LocalAddr()
	}
	return pipeAddr{side: "listen"}
}
