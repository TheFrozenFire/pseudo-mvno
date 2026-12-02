package sctp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"
)

const (
	defaultPort     = 3868
	cookieBodyLen   = 34
	cookieMACLen    = 32
	cookieLifetime  = 60 * time.Second
	outboundStreams = 16
	inboundStreams  = 16
)

// Listener accepts associations on pc.
//
// The read loop starts in Listen, so an INIT that arrives before Accept is
// not stuck in the socket. Close closes pc.
type Listener struct {
	pc     net.PacketConn
	secret []byte
	port   uint16

	mu      sync.Mutex
	conns   map[string]*Conn
	pending []*Conn
	closed  bool
	wake    chan struct{}
}

// Listen starts accepting associations on pc.
func Listen(pc net.PacketConn) (*Listener, error) {
	if pc == nil {
		return nil, errors.New("sctp: packet conn is required")
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		_ = pc.Close()
		return nil, err
	}
	l := &Listener{
		pc:     pc,
		secret: secret,
		port:   defaultPort,
		conns:  make(map[string]*Conn),
		wake:   make(chan struct{}, 1),
	}
	go l.loop()
	return l, nil
}

func (l *Listener) loop() {
	buf := make([]byte, 65535)
	for {
		n, addr, err := l.pc.ReadFrom(buf)
		if err != nil {
			l.mu.Lock()
			l.closed = true
			conns := l.conns
			l.conns = map[string]*Conn{}
			l.mu.Unlock()
			l.notify()
			for _, c := range conns {
				c.underlayDown(err)
			}
			return
		}
		if addr == nil || !validChecksum(buf[:n]) {
			continue
		}
		h, chunks, err := parsePacket(buf[:n])
		if err != nil || len(chunks) == 0 || h.dst != l.port {
			continue
		}
		l.dispatch(addr, h, chunks)
	}
}

func (l *Listener) dispatch(addr net.Addr, h header, chunks []chunk) {
	key := addr.String()
	l.mu.Lock()
	c := l.conns[key]
	closed := l.closed
	l.mu.Unlock()
	if c != nil {
		c.inject(h, chunks)
		return
	}
	if closed {
		return
	}
	switch chunks[0].typ {
	case chunkInit:
		if h.tag != 0 {
			return
		}
		l.replyInit(addr, h, chunks[0])
	case chunkCookieEcho:
		l.acceptCookie(addr, h, chunks)
	default:
	}
}

func (l *Listener) replyInit(addr net.Addr, h header, ch chunk) {
	init, ok := parseInit(ch.value)
	if !ok || init.tag == 0 || init.out == 0 || init.in == 0 || init.rwnd == 0 {
		return
	}
	myTag, err := randU32()
	if err != nil {
		return
	}
	myTSN, err := randU32()
	if err != nil {
		return
	}
	out := min(uint16(outboundStreams), init.in)
	in := min(uint16(inboundStreams), init.out)
	if out == 0 || in == 0 {
		return
	}
	body := encodeCookie(init.tag, myTag, init.tsn, myTSN, init.rwnd, out, in, h.src, time.Now().UnixNano())
	value := initValue(myTag, recvWindow, out, in, myTSN)
	value = appendParam(value, paramStateCookie, sealCookie(l.secret, body))
	pkt := buildPacket(l.port, h.src, init.tag, chunk{typ: chunkInitAck, value: value})
	_, _ = l.pc.WriteTo(pkt, addr)
}

func (l *Listener) acceptCookie(addr net.Addr, h header, chunks []chunk) {
	body, ok := openCookie(l.secret, chunks[0].value)
	if !ok || len(body) < cookieBodyLen {
		l.sendAbort(addr, h, causeInvalidParam, nil)
		return
	}
	issued := time.Unix(0, int64(binary.BigEndian.Uint64(body[26:34])))
	if age := time.Since(issued); age > cookieLifetime || issued.After(time.Now().Add(time.Minute)) {
		var stale uint32
		if age > 0 {
			us := age / time.Microsecond
			if us > 0xffffffff {
				stale = 0xffffffff
			} else {
				stale = uint32(us)
			}
		}
		l.sendAbort(addr, h, causeStaleCookie, putUint32(stale))
		return
	}
	myTag := binary.BigEndian.Uint32(body[4:8])
	peerPort := binary.BigEndian.Uint16(body[24:26])
	if h.tag != myTag || h.src != peerPort || h.dst != l.port {
		l.sendAbort(addr, h, causeInvalidParam, nil)
		return
	}

	key := addr.String()
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	if existing := l.conns[key]; existing != nil {
		l.mu.Unlock()
		existing.inject(h, chunks)
		return
	}
	c := l.newServerConn(addr, body)
	l.conns[key] = c
	l.pending = append(l.pending, c)
	l.mu.Unlock()
	l.notify()
	go c.timerLoop()
	c.inject(h, chunks)
}

func (l *Listener) newServerConn(addr net.Addr, body []byte) *Conn {
	c := newConn(l.pc, addr)
	c.srcPort = l.port
	c.dstPort = binary.BigEndian.Uint16(body[24:26])
	c.peerTag = binary.BigEndian.Uint32(body[0:4])
	c.myTag = binary.BigEndian.Uint32(body[4:8])
	c.cumTSN = binary.BigEndian.Uint32(body[8:12]) - 1
	c.nextTSN = binary.BigEndian.Uint32(body[12:16])
	c.peerRWND = binary.BigEndian.Uint32(body[16:20])
	c.server = true
	c.state = stateEstablished
	c.estClosed = true
	close(c.established)
	c.onClose = func() { l.remove(addr.String()) }
	return c
}

func (l *Listener) remove(key string) {
	l.mu.Lock()
	delete(l.conns, key)
	l.mu.Unlock()
}

func (l *Listener) sendAbort(addr net.Addr, h header, cause uint16, extra []byte) {
	n := 4 + len(extra)
	val := make([]byte, n)
	binary.BigEndian.PutUint16(val[0:2], cause)
	binary.BigEndian.PutUint16(val[2:4], uint16(n))
	copy(val[4:], extra)
	pkt := buildPacket(h.dst, h.src, h.tag, chunk{typ: chunkAbort, flags: flagT, value: val})
	_, _ = l.pc.WriteTo(pkt, addr)
}

// Accept implements net.Listener.
func (l *Listener) Accept() (net.Conn, error) {
	for {
		l.mu.Lock()
		if len(l.pending) > 0 {
			c := l.pending[0]
			l.pending = l.pending[1:]
			l.mu.Unlock()
			return c, nil
		}
		if l.closed {
			l.mu.Unlock()
			return nil, net.ErrClosed
		}
		l.mu.Unlock()
		<-l.wake
	}
}

// Close stops Accept, shuts down associations, and closes pc.
func (l *Listener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	l.closed = true
	conns := l.conns
	l.conns = map[string]*Conn{}
	l.mu.Unlock()
	l.notify()
	for _, c := range conns {
		_ = c.Close()
	}
	return l.pc.Close()
}

// Addr returns the underlay address Accept is reading from.
func (l *Listener) Addr() net.Addr { return l.pc.LocalAddr() }

func (l *Listener) notify() {
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

func sealCookie(secret, body []byte) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	return append(append([]byte{}, body...), m.Sum(nil)...)
}

func openCookie(secret, cookie []byte) ([]byte, bool) {
	if len(cookie) < cookieMACLen {
		return nil, false
	}
	body := cookie[:len(cookie)-cookieMACLen]
	mac := cookie[len(cookie)-cookieMACLen:]
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	if !hmac.Equal(mac, m.Sum(nil)) {
		return nil, false
	}
	out := make([]byte, len(body))
	copy(out, body)
	return out, true
}

func encodeCookie(peerTag, myTag, peerTSN, myTSN, peerRWND uint32, out, in, peerPort uint16, issued int64) []byte {
	b := make([]byte, cookieBodyLen)
	binary.BigEndian.PutUint32(b[0:4], peerTag)
	binary.BigEndian.PutUint32(b[4:8], myTag)
	binary.BigEndian.PutUint32(b[8:12], peerTSN)
	binary.BigEndian.PutUint32(b[12:16], myTSN)
	binary.BigEndian.PutUint32(b[16:20], peerRWND)
	binary.BigEndian.PutUint16(b[20:22], out)
	binary.BigEndian.PutUint16(b[22:24], in)
	binary.BigEndian.PutUint16(b[24:26], peerPort)
	binary.BigEndian.PutUint64(b[26:34], uint64(issued))
	return b
}

func randU32() (uint32, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	v := binary.BigEndian.Uint32(b[:])
	if v == 0 {
		v = 1
	}
	return v, nil
}
