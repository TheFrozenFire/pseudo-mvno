package sctp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"time"
)

// Lab RTO bounds. RFC 9260 suggests 3s initial and 1s minimum for the public
// Internet; these are the values a short simulated link can recover with.
// recvWindow is the advertised a_rwnd. Flight size is subtracted from it
// because those bytes are still on the path and not yet in the peer buffer.
const (
	rtoInitial     = 200 * time.Millisecond
	rtoMin         = 100 * time.Millisecond
	rtoMax         = 60 * time.Second
	pathMTU        = 1200
	recvWindow     = 256 << 10
	maxInitSends   = 8
	maxDataRetrans = 5
	hbInterval     = 30 * time.Second
	shutdownGrace  = 2 * time.Second
	tickEvery      = 20 * time.Millisecond
	ppidDiameter   = 46
	maxPayload     = pathMTU - commonHeaderLen - dataHeaderLen
)

var (
	errAssocAborted = errors.New("sctp: association aborted")
	errHandshake    = errors.New("sctp: handshake failed")
)

type assocState uint8

const (
	stateClosed assocState = iota
	stateCookieWait
	stateCookieEchoed
	stateEstablished
	stateShutdownPending
	stateShutdownSent
	stateShutdownReceived
	stateShutdownAckSent
)

type outbound struct {
	tsn     uint32
	ssn     uint16
	flags   byte
	payload []byte
	sent    bool
	acked   bool
	sentAt  time.Time
	sends   int
	misses  int
	fast    bool
	force   bool
}

type inboundData struct {
	flags byte
	sid   uint16
	ssn   uint16
	ppid  uint32
	data  []byte
}

type assembler struct {
	open bool
	ssn  uint16
	buf  []byte
}

type sackGap struct {
	start uint16
	end   uint16
}

// Conn is one established, or still opening, SCTP association.
//
// Write queues one user message. Read returns the reassembled byte stream
// in TSN order. Close performs a graceful shutdown and, if the peer does
// not finish it, aborts after shutdownGrace.
type Conn struct {
	mu   sync.Mutex
	cond *sync.Cond

	pc     net.PacketConn
	remote net.Addr
	ownPC  bool
	server bool

	srcPort  uint16
	dstPort  uint16
	myTag    uint32
	peerTag  uint32
	nextTSN  uint32
	nextSSN  uint16
	cumTSN   uint32
	peerCum  uint32
	haveCum  bool
	peerRWND uint32

	cwnd     int
	ssthresh int
	flight   int
	rto      time.Duration
	srtt     time.Duration
	rttvar   time.Duration
	haveRTT  bool
	caAcc    int
	inFast   bool

	out       []*outbound
	ooo       map[uint32]inboundData
	asm       assembler
	recvBuf   []byte
	buffered  int
	sackDue   bool
	cookie    []byte
	appClosed bool
	peerDone  bool
	eofDrain  bool
	readErr   error
	failErr   error

	state          assocState
	handshakeRTO   time.Duration
	handshakeAt    time.Time
	handshakeSends int
	ctrlAt         time.Time
	lastRx         time.Time
	hbAt           time.Time
	hbOut          bool
	hbMiss         int

	established chan struct{}
	estClosed   bool
	done        chan struct{}
	doneClosed  bool
	onClose     func()

	rdeadline time.Time
	wdeadline time.Time
}

func newConn(pc net.PacketConn, remote net.Addr) *Conn {
	now := time.Now()
	c := &Conn{
		pc:           pc,
		remote:       remote,
		ooo:          make(map[uint32]inboundData),
		rto:          rtoInitial,
		handshakeRTO: rtoInitial,
		cwnd:         initialCwnd(),
		ssthresh:     recvWindow,
		peerRWND:     recvWindow,
		established:  make(chan struct{}),
		done:         make(chan struct{}),
		lastRx:       now,
		hbAt:         now,
	}
	c.cond = sync.NewCond(&c.mu)
	return c
}

func initialCwnd() int {
	upper := 4 * pathMTU
	lower := max(2*pathMTU, 4380)
	return min(upper, lower)
}

// Dial associates pc with remote and returns the connection once the
// cookie handshake has finished. pc is closed when the association closes
// or the handshake fails. Cancelling ctx aborts an unfinished handshake and
// does not affect a connection Dial has already returned.
func Dial(ctx context.Context, pc net.PacketConn, remote net.Addr) (*Conn, error) {
	if ctx == nil {
		return nil, errors.New("sctp: context is required")
	}
	if pc == nil || remote == nil {
		return nil, errors.New("sctp: packet conn and remote address are required")
	}
	myTag, err := randU32()
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	myTSN, err := randU32()
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	src, err := randPort()
	if err != nil {
		_ = pc.Close()
		return nil, err
	}
	c := newConn(pc, remote)
	c.ownPC = true
	c.srcPort = src
	c.dstPort = defaultPort
	c.myTag = myTag
	c.nextTSN = myTSN
	c.state = stateCookieWait
	c.handshakeAt = time.Now()
	c.handshakeSends = 1
	pkt := c.initPacket()
	go c.readLoop()
	go c.timerLoop()
	if err := c.writePacket(pkt); err != nil {
		c.underlayDown(err)
		_ = pc.Close()
		return nil, err
	}
	select {
	case <-c.established:
		return c, nil
	case <-c.done:
		_ = pc.Close()
		if c.failErr != nil {
			return nil, c.failErr
		}
		return nil, errHandshake
	case <-ctx.Done():
		c.forceAbort()
		_ = pc.Close()
		return nil, ctx.Err()
	}
}

func randPort() (uint16, error) {
	v, err := randU32()
	if err != nil {
		return 0, err
	}
	p := uint16(v)
	if p == 0 {
		return 1, nil
	}
	return p, nil
}

func (c *Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		if len(c.recvBuf) > 0 {
			n := copy(p, c.recvBuf)
			c.recvBuf = c.recvBuf[n:]
			c.buffered -= n
			if c.buffered < 0 {
				c.buffered = 0
			}
			if len(c.recvBuf) == 0 && c.eofDrain && c.readErr == nil {
				c.readErr = io.EOF
			}
			c.sackDue = true
			return n, nil
		}
		if c.readErr != nil {
			return 0, c.readErr
		}
		if dl := c.rdeadline; !dl.IsZero() && !time.Now().Before(dl) {
			return 0, os.ErrDeadlineExceeded
		}
		c.cond.Wait()
	}
}

func (c *Conn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	off := 0
	var ssn uint16
	haveSSN := false
	for off < len(p) {
		c.mu.Lock()
		for {
			if !c.writableLocked() {
				err := c.failErr
				if err == nil {
					err = net.ErrClosed
				}
				c.mu.Unlock()
				if off == 0 {
					return 0, err
				}
				return off, err
			}
			if dl := c.wdeadline; !dl.IsZero() && !time.Now().Before(dl) {
				c.mu.Unlock()
				if off == 0 {
					return 0, os.ErrDeadlineExceeded
				}
				return off, os.ErrDeadlineExceeded
			}
			n := min(maxPayload, len(p)-off)
			if c.queuedLocked()+n <= recvWindow {
				break
			}
			c.cond.Wait()
		}
		if !haveSSN {
			ssn = c.nextSSN
			c.nextSSN++
			haveSSN = true
		}
		n := min(maxPayload, len(p)-off)
		payload := make([]byte, n)
		copy(payload, p[off:off+n])
		flags := byte(0)
		if off == 0 {
			flags |= flagBegin
		}
		if off+n == len(p) {
			flags |= flagEnd
		}
		c.out = append(c.out, &outbound{tsn: c.nextTSN, ssn: ssn, flags: flags, payload: payload})
		c.nextTSN++
		off += n
		pkts := c.pumpLocked(time.Now())
		c.mu.Unlock()
		c.flush(pkts)
	}
	return len(p), nil
}

func (c *Conn) writableLocked() bool {
	return c.state == stateEstablished && !c.appClosed
}

func (c *Conn) queuedLocked() int {
	n := 0
	for _, d := range c.out {
		if !d.acked {
			n += len(d.payload)
		}
	}
	return n
}

// Close shuts the association down. A peer that does not complete the
// shutdown is aborted after shutdownGrace so both sides can close together
// without waiting on each other.
func (c *Conn) Close() error {
	c.mu.Lock()
	if c.state == stateClosed {
		own := c.ownPC
		c.ownPC = false
		c.mu.Unlock()
		if own {
			_ = c.pc.Close()
		}
		return nil
	}
	c.appClosed = true
	pkts := c.advanceShutdownLocked(time.Now())
	c.mu.Unlock()
	c.flush(pkts)

	timer := time.NewTimer(shutdownGrace)
	select {
	case <-c.done:
		timer.Stop()
	case <-timer.C:
		c.forceAbort()
	}
	c.mu.Lock()
	own := c.ownPC
	c.ownPC = false
	c.mu.Unlock()
	if own {
		_ = c.pc.Close()
	}
	return nil
}

func (c *Conn) LocalAddr() net.Addr { return sctpAddr{port: c.srcPort} }
func (c *Conn) RemoteAddr() net.Addr {
	if c.remote != nil {
		return c.remote
	}
	return sctpAddr{port: c.dstPort}
}

type sctpAddr struct{ port uint16 }

func (a sctpAddr) Network() string { return "sctp" }
func (a sctpAddr) String() string  { return fmt.Sprintf(":%d", a.port) }

func (c *Conn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.rdeadline = t
	c.cond.Broadcast()
	c.mu.Unlock()
	return nil
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.wdeadline = t
	c.cond.Broadcast()
	c.mu.Unlock()
	return nil
}

func (c *Conn) readLoop() {
	buf := make([]byte, 65535)
	for {
		n, addr, err := c.pc.ReadFrom(buf)
		if err != nil {
			c.underlayDown(err)
			return
		}
		if c.remote != nil && addr != nil && addr.String() != c.remote.String() {
			continue
		}
		if !validChecksum(buf[:n]) {
			continue
		}
		h, chunks, err := parsePacket(buf[:n])
		if err != nil || len(chunks) == 0 {
			continue
		}
		c.inject(h, chunks)
	}
}

func (c *Conn) timerLoop() {
	ticker := time.NewTicker(tickEvery)
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case now := <-ticker.C:
			c.onTick(now)
		}
	}
}

func (c *Conn) onTick(now time.Time) {
	c.mu.Lock()
	pkts, hook := c.tickLocked(now)
	c.cond.Broadcast()
	c.mu.Unlock()
	c.commit(pkts, hook)
}

func (c *Conn) tickLocked(now time.Time) ([][]byte, func()) {
	switch c.state {
	case stateClosed:
		return nil, nil
	case stateCookieWait:
		return c.retransmitHandshakeLocked(now, c.initPacket())
	case stateCookieEchoed:
		return c.retransmitHandshakeLocked(now, c.controlPacket(chunkCookieEcho, 0, c.cookie))
	}
	pkts, hook := c.expireLocked(now)
	if c.state == stateClosed {
		return pkts, hook
	}
	if more, hk := c.heartbeatLocked(now); hk != nil {
		return append(pkts, more...), hk
	} else {
		pkts = append(pkts, more...)
	}
	pkts = append(pkts, c.advanceShutdownLocked(now)...)
	pkts = append(pkts, c.pumpLocked(now)...)
	return pkts, nil
}

func (c *Conn) inject(h header, chunks []chunk) {
	c.mu.Lock()
	pkts, hook := c.recvLocked(h, chunks, time.Now())
	c.mu.Unlock()
	c.commit(pkts, hook)
}

func (c *Conn) recvLocked(h header, chunks []chunk, now time.Time) ([][]byte, func()) {
	if c.state == stateClosed || len(chunks) == 0 {
		return nil, nil
	}
	if h.dst != c.srcPort || h.src != c.dstPort || !c.tagOK(h.tag, chunks[0]) {
		return nil, nil
	}
	c.lastRx = now
	var pkts [][]byte
	var hook func()
	for _, ch := range chunks {
		more, hk, stop := c.onChunkLocked(ch, now)
		pkts = append(pkts, more...)
		if hk != nil {
			hook = hk
		}
		if stop || c.state == stateClosed {
			break
		}
	}
	if c.state != stateClosed {
		pkts = append(pkts, c.advanceShutdownLocked(now)...)
		pkts = append(pkts, c.pumpLocked(now)...)
	}
	return pkts, hook
}

func (c *Conn) tagOK(tag uint32, first chunk) bool {
	if first.typ == chunkAbort || first.typ == chunkShutdownComplete {
		if first.flags&flagT != 0 {
			return c.peerTag != 0 && tag == c.peerTag
		}
	}
	if first.typ == chunkInit {
		return tag == 0
	}
	return tag == c.myTag
}

func (c *Conn) onChunkLocked(ch chunk, now time.Time) ([][]byte, func(), bool) {
	switch ch.typ {
	case chunkInitAck:
		return c.onInitAckLocked(ch, now)
	case chunkCookieAck:
		if c.state == stateCookieEchoed {
			c.markEstablishedLocked()
		}
		return nil, nil, false
	case chunkCookieEcho:
		if c.server && c.state != stateClosed && c.state != stateCookieWait && c.state != stateCookieEchoed {
			return [][]byte{c.controlPacket(chunkCookieAck, 0, nil)}, nil, false
		}
		return nil, nil, false
	case chunkData:
		c.onDataLocked(ch)
		return nil, nil, false
	case chunkSack:
		c.onSackLocked(ch, now)
		return nil, nil, false
	case chunkHeartbeat:
		return [][]byte{c.controlPacket(chunkHeartbeatAck, 0, ch.value)}, nil, false
	case chunkHeartbeatAck:
		c.hbOut = false
		c.hbMiss = 0
		return nil, nil, false
	case chunkAbort:
		pkts, hook := c.enterClosedLocked(errAssocAborted, false)
		return pkts, hook, true
	case chunkShutdown:
		pkts, hook := c.onShutdownLocked(ch, now)
		return pkts, hook, false
	case chunkShutdownAck:
		pkt := c.controlPacket(chunkShutdownComplete, 0, nil)
		pkts, hook := c.enterClosedLocked(io.EOF, false)
		return append([][]byte{pkt}, pkts...), hook, true
	case chunkShutdownComplete:
		pkts, hook := c.enterClosedLocked(io.EOF, false)
		return pkts, hook, true
	default:
		if ch.typ>>6 <= 1 {
			return nil, nil, true
		}
		return nil, nil, false
	}
}

func (c *Conn) onInitAckLocked(ch chunk, now time.Time) ([][]byte, func(), bool) {
	if c.state != stateCookieWait {
		return nil, nil, false
	}
	init, ok := parseInit(ch.value)
	if !ok || init.tag == 0 || len(init.cookie) == 0 || init.rwnd == 0 {
		return nil, nil, false
	}
	c.peerTag = init.tag
	c.peerRWND = init.rwnd
	c.cumTSN = init.tsn - 1
	c.cookie = init.cookie
	c.state = stateCookieEchoed
	c.handshakeAt = now
	c.handshakeRTO = rtoInitial
	c.handshakeSends = 1
	return [][]byte{c.controlPacket(chunkCookieEcho, 0, c.cookie)}, nil, false
}

func (c *Conn) onDataLocked(ch chunk) {
	if len(ch.value) < 12 {
		return
	}
	// COOKIE-ECHOED still accepts DATA. A peer can send as soon as it has
	// created the association, which may be before this side has seen COOKIE-ACK.
	open := c.state == stateEstablished || c.state == stateCookieEchoed || c.state == stateShutdownPending || c.state == stateShutdownSent || c.state == stateShutdownReceived
	if !open {
		return
	}
	c.sackDue = true
	if c.peerDone {
		return
	}
	tsn := binary.BigEndian.Uint32(ch.value[0:4])
	if !tsnAfter(tsn, c.cumTSN) {
		return
	}
	if _, exists := c.ooo[tsn]; exists {
		return
	}
	in := inboundData{
		flags: ch.flags,
		sid:   binary.BigEndian.Uint16(ch.value[4:6]),
		ssn:   binary.BigEndian.Uint16(ch.value[6:8]),
		ppid:  binary.BigEndian.Uint32(ch.value[8:12]),
		data:  append([]byte(nil), ch.value[12:]...),
	}
	if c.buffered+len(in.data) > recvWindow {
		return
	}
	c.ooo[tsn] = in
	c.buffered += len(in.data)
	c.drainLocked()
}

func (c *Conn) drainLocked() {
	for {
		next := c.cumTSN + 1
		in, ok := c.ooo[next]
		if !ok {
			break
		}
		delete(c.ooo, next)
		c.cumTSN = next
		c.deliverLocked(in)
	}
}

func (c *Conn) deliverLocked(in inboundData) {
	if in.sid != 0 {
		return
	}
	begin := in.flags&flagBegin != 0
	end := in.flags&flagEnd != 0
	switch {
	case begin && end:
		c.asm = assembler{}
		c.appendRecvLocked(in.data)
	case begin:
		c.asm.open = true
		c.asm.ssn = in.ssn
		c.asm.buf = append([]byte(nil), in.data...)
	case end:
		if !c.asm.open || c.asm.ssn != in.ssn {
			return
		}
		c.asm.buf = append(c.asm.buf, in.data...)
		c.appendRecvLocked(c.asm.buf)
		c.asm = assembler{}
	default:
		if !c.asm.open || c.asm.ssn != in.ssn {
			return
		}
		c.asm.buf = append(c.asm.buf, in.data...)
	}
}

func (c *Conn) appendRecvLocked(p []byte) {
	if len(p) == 0 {
		return
	}
	c.recvBuf = append(c.recvBuf, p...)
	c.cond.Broadcast()
}

func (c *Conn) onSackLocked(ch chunk, now time.Time) {
	cum, rwnd, gaps, ok := parseSack(ch.value)
	if !ok {
		return
	}
	c.applySackLocked(cum, rwnd, gaps, now)
}

func (c *Conn) onShutdownLocked(ch chunk, now time.Time) ([][]byte, func()) {
	if len(ch.value) < 4 {
		return nil, nil
	}
	c.applySackLocked(binary.BigEndian.Uint32(ch.value[:4]), c.peerRWND, nil, now)
	c.notePeerDoneLocked()
	switch c.state {
	case stateEstablished, stateShutdownPending:
		if c.hasOutstanding() {
			c.state = stateShutdownReceived
			return nil, nil
		}
		c.state = stateShutdownAckSent
		c.ctrlAt = now
		return [][]byte{c.controlPacket(chunkShutdownAck, 0, nil)}, nil
	case stateShutdownSent, stateShutdownReceived:
		if c.state == stateShutdownReceived && c.hasOutstanding() {
			return nil, nil
		}
		c.state = stateShutdownAckSent
		c.ctrlAt = now
		return [][]byte{c.controlPacket(chunkShutdownAck, 0, nil)}, nil
	case stateShutdownAckSent:
		return [][]byte{c.controlPacket(chunkShutdownAck, 0, nil)}, nil
	default:
		return nil, nil
	}
}

func (c *Conn) notePeerDoneLocked() {
	c.peerDone = true
	if len(c.ooo) > 0 || c.asm.open {
		if c.readErr == nil {
			c.readErr = errors.New("sctp: shutdown with a data gap")
		}
		c.cond.Broadcast()
		return
	}
	c.eofDrain = true
	if len(c.recvBuf) == 0 && c.readErr == nil {
		c.readErr = io.EOF
	}
	c.cond.Broadcast()
}

func (c *Conn) applySackLocked(cum, rwnd uint32, gaps []sackGap, now time.Time) {
	c.peerRWND = rwnd
	hi := cum
	for _, g := range gaps {
		end := cum + uint32(g.end)
		if tsnAfter(end, hi) {
			hi = end
		}
	}
	newly := 0
	advanced := !c.haveCum || tsnAfter(cum, c.peerCum)
	c.haveCum = true
	c.peerCum = cum
	for _, d := range c.out {
		if d.acked || !d.sent {
			continue
		}
		if !tsnAfter(d.tsn, cum) || inGap(d.tsn, cum, gaps) {
			d.acked = true
			c.flight -= len(d.payload)
			newly += len(d.payload)
			if d.sends == 1 && !d.sentAt.IsZero() {
				c.measure(now.Sub(d.sentAt))
			}
			continue
		}
		if !tsnAfter(d.tsn, hi) {
			d.misses++
			if d.misses >= 3 && !d.fast {
				d.fast = true
				d.force = true
				if !c.inFast {
					c.inFast = true
					c.ssthresh = max(c.cwnd/2, 4*pathMTU)
					c.cwnd = c.ssthresh
				}
			}
		}
	}
	if c.flight < 0 {
		c.flight = 0
	}
	for len(c.out) > 0 && c.out[0].acked {
		c.out = c.out[1:]
	}
	if advanced {
		c.inFast = false
	}
	if newly > 0 {
		c.grow(newly)
	}
	c.cond.Broadcast()
}

func (c *Conn) grow(newly int) {
	if c.cwnd <= c.ssthresh {
		c.cwnd += min(newly, pathMTU)
		return
	}
	c.caAcc += newly
	if c.cwnd > 0 && c.caAcc >= c.cwnd {
		c.caAcc -= c.cwnd
		c.cwnd += pathMTU
	}
}

func (c *Conn) measure(rtt time.Duration) {
	if rtt < 0 {
		rtt = 0
	}
	if !c.haveRTT {
		c.srtt = rtt
		c.rttvar = rtt / 2
		c.haveRTT = true
	} else {
		delta := c.srtt - rtt
		if delta < 0 {
			delta = -delta
		}
		c.rttvar = (3*c.rttvar + delta) / 4
		c.srtt = (7*c.srtt + rtt) / 8
	}
	rto := c.srtt + 4*c.rttvar
	if rto < rtoMin {
		rto = rtoMin
	}
	if rto > rtoMax {
		rto = rtoMax
	}
	c.rto = rto
}

func inGap(tsn, cum uint32, gaps []sackGap) bool {
	if !tsnAfter(tsn, cum) {
		return false
	}
	off := tsn - cum
	if off > 65535 {
		return false
	}
	for _, g := range gaps {
		if g.start > 0 && off >= uint32(g.start) && off <= uint32(g.end) {
			return true
		}
	}
	return false
}

func parseSack(v []byte) (cum, rwnd uint32, gaps []sackGap, ok bool) {
	if len(v) < 12 {
		return 0, 0, nil, false
	}
	cum = binary.BigEndian.Uint32(v[0:4])
	rwnd = binary.BigEndian.Uint32(v[4:8])
	ng := int(binary.BigEndian.Uint16(v[8:10]))
	nd := int(binary.BigEndian.Uint16(v[10:12]))
	if len(v) < 12+4*ng+4*nd {
		return 0, 0, nil, false
	}
	gaps = make([]sackGap, ng)
	for i := 0; i < ng; i++ {
		off := 12 + 4*i
		gaps[i] = sackGap{
			start: binary.BigEndian.Uint16(v[off : off+2]),
			end:   binary.BigEndian.Uint16(v[off+2 : off+4]),
		}
	}
	return cum, rwnd, gaps, true
}

func (c *Conn) expireLocked(now time.Time) ([][]byte, func()) {
	timed := false
	for _, d := range c.out {
		if !d.sent || d.acked || d.sentAt.IsZero() {
			continue
		}
		if now.Sub(d.sentAt) < c.rto {
			continue
		}
		if d.sends >= maxDataRetrans {
			return c.enterClosedLocked(errAssocAborted, true)
		}
		if !timed {
			timed = true
			c.ssthresh = max(c.cwnd/2, 4*pathMTU)
			c.cwnd = pathMTU
			if c.rto*2 > rtoMax {
				c.rto = rtoMax
			} else {
				c.rto *= 2
			}
			c.inFast = false
		}
		d.force = true
		d.misses = 0
	}
	return nil, nil
}

func (c *Conn) heartbeatLocked(now time.Time) ([][]byte, func()) {
	if c.state != stateEstablished {
		return nil, nil
	}
	if c.hbOut && now.Sub(c.hbAt) >= c.rto {
		c.hbOut = false
		c.hbMiss++
		if c.hbMiss >= maxDataRetrans {
			return c.enterClosedLocked(errAssocAborted, true)
		}
	}
	if c.hbOut || now.Sub(c.lastRx) < hbInterval {
		return nil, nil
	}
	info := make([]byte, 8)
	binary.BigEndian.PutUint64(info, uint64(now.UnixNano()))
	c.hbOut = true
	c.hbAt = now
	return [][]byte{c.controlPacket(chunkHeartbeat, 0, appendParam(nil, paramHeartbeat, info))}, nil
}

func (c *Conn) retransmitHandshakeLocked(now time.Time, pkt []byte) ([][]byte, func()) {
	if now.Sub(c.handshakeAt) < c.handshakeRTO {
		return nil, nil
	}
	if c.handshakeSends >= maxInitSends {
		return c.enterClosedLocked(errHandshake, c.peerTag != 0)
	}
	c.handshakeSends++
	c.handshakeAt = now
	if c.handshakeRTO*2 > rtoMax {
		c.handshakeRTO = rtoMax
	} else {
		c.handshakeRTO *= 2
	}
	return [][]byte{pkt}, nil
}

func (c *Conn) advanceShutdownLocked(now time.Time) [][]byte {
	switch c.state {
	case stateEstablished:
		if !c.appClosed {
			return nil
		}
		if c.hasOutstanding() {
			c.state = stateShutdownPending
			return nil
		}
		c.state = stateShutdownSent
		c.ctrlAt = now
		return [][]byte{c.shutdownPacket()}
	case stateShutdownPending:
		if c.hasOutstanding() {
			return nil
		}
		c.state = stateShutdownSent
		c.ctrlAt = now
		return [][]byte{c.shutdownPacket()}
	case stateShutdownReceived:
		if c.hasOutstanding() {
			return nil
		}
		c.state = stateShutdownAckSent
		c.ctrlAt = now
		return [][]byte{c.controlPacket(chunkShutdownAck, 0, nil)}
	case stateShutdownSent, stateShutdownAckSent:
		if now.Sub(c.ctrlAt) < c.rto {
			return nil
		}
		c.ctrlAt = now
		if c.state == stateShutdownSent {
			return [][]byte{c.shutdownPacket()}
		}
		return [][]byte{c.controlPacket(chunkShutdownAck, 0, nil)}
	default:
		return nil
	}
}

func (c *Conn) hasOutstanding() bool {
	for _, d := range c.out {
		if !d.acked {
			return true
		}
	}
	return false
}

func (c *Conn) pumpLocked(now time.Time) [][]byte {
	if c.state == stateClosed || c.peerTag == 0 {
		return nil
	}
	var pkts [][]byte
	if c.sackDue && c.state != stateCookieWait {
		pkts = append(pkts, c.sackPacket())
	}
	if c.state == stateShutdownAckSent || c.state == stateCookieWait || c.state == stateCookieEchoed {
		return pkts
	}
	for _, d := range c.out {
		if d.acked {
			continue
		}
		if d.sent && !d.force {
			continue
		}
		if !d.sent && !c.canSend(len(d.payload)) {
			break
		}
		if !d.sent {
			c.flight += len(d.payload)
		}
		pkts = append(pkts, c.dataPacket(d))
		d.sent = true
		d.force = false
		d.sentAt = now
		d.sends++
	}
	return pkts
}

func (c *Conn) canSend(n int) bool {
	if c.flight == 0 {
		return true
	}
	if c.flight+n > c.cwnd {
		return false
	}
	return c.flight+n <= int(c.peerRWND)
}

func (c *Conn) sackPacket() []byte {
	var tsns []uint32
	for tsn := range c.ooo {
		if tsnAfter(tsn, c.cumTSN) {
			tsns = append(tsns, tsn)
		}
	}
	slices.SortFunc(tsns, func(a, b uint32) int {
		if tsnBefore(a, b) {
			return -1
		}
		if a == b {
			return 0
		}
		return 1
	})
	var gaps []sackGap
	for i := 0; i < len(tsns); {
		start := tsns[i] - c.cumTSN
		end := start
		j := i + 1
		for j < len(tsns) && tsns[j] == c.cumTSN+end+1 {
			end = tsns[j] - c.cumTSN
			j++
		}
		if start > 0 && start <= 65535 && end <= 65535 {
			gaps = append(gaps, sackGap{start: uint16(start), end: uint16(end)})
		}
		i = j
	}
	val := make([]byte, 12+4*len(gaps))
	binary.BigEndian.PutUint32(val[0:4], c.cumTSN)
	binary.BigEndian.PutUint32(val[4:8], c.aRwnd())
	binary.BigEndian.PutUint16(val[8:10], uint16(len(gaps)))
	for i, g := range gaps {
		off := 12 + 4*i
		binary.BigEndian.PutUint16(val[off:off+2], g.start)
		binary.BigEndian.PutUint16(val[off+2:off+4], g.end)
	}
	c.sackDue = false
	return c.controlPacket(chunkSack, 0, val)
}

func (c *Conn) aRwnd() uint32 {
	if c.buffered >= recvWindow {
		return 0
	}
	return uint32(recvWindow - c.buffered)
}

func (c *Conn) dataPacket(d *outbound) []byte {
	val := make([]byte, 12+len(d.payload))
	binary.BigEndian.PutUint32(val[0:4], d.tsn)
	binary.BigEndian.PutUint16(val[6:8], d.ssn)
	binary.BigEndian.PutUint32(val[8:12], ppidDiameter)
	copy(val[12:], d.payload)
	return buildPacket(c.srcPort, c.dstPort, c.peerTag, chunk{typ: chunkData, flags: d.flags, value: val})
}

func (c *Conn) shutdownPacket() []byte {
	return c.controlPacket(chunkShutdown, 0, putUint32(c.cumTSN))
}

func (c *Conn) controlPacket(typ, flags byte, value []byte) []byte {
	return buildPacket(c.srcPort, c.dstPort, c.peerTag, chunk{typ: typ, flags: flags, value: value})
}

func (c *Conn) initPacket() []byte {
	val := initValue(c.myTag, recvWindow, outboundStreams, inboundStreams, c.nextTSN)
	return buildPacket(c.srcPort, c.dstPort, 0, chunk{typ: chunkInit, value: val})
}

func (c *Conn) markEstablishedLocked() {
	if c.state == stateEstablished {
		return
	}
	c.state = stateEstablished
	if !c.estClosed {
		c.estClosed = true
		close(c.established)
	}
	c.cond.Broadcast()
}

func (c *Conn) enterClosedLocked(err error, abort bool) ([][]byte, func()) {
	if c.state == stateClosed {
		return nil, nil
	}
	c.state = stateClosed
	if err == nil {
		err = io.EOF
	}
	if c.readErr == nil {
		c.readErr = err
	}
	if c.failErr == nil {
		c.failErr = err
	}
	hook := c.onClose
	c.onClose = nil
	c.cond.Broadcast()
	if abort && c.peerTag != 0 {
		return [][]byte{c.controlPacket(chunkAbort, 0, nil)}, hook
	}
	return nil, hook
}

// commit sends pkts, then wakes waiters of a closed association.
// done is closed after the write so Close does not drop the final packet
// by closing the underlay first.
func (c *Conn) commit(pkts [][]byte, hook func()) {
	if hook != nil {
		hook()
	}
	c.flush(pkts)
	c.mu.Lock()
	if c.state == stateClosed && !c.doneClosed {
		c.doneClosed = true
		close(c.done)
	}
	c.mu.Unlock()
}

func (c *Conn) forceAbort() {
	c.mu.Lock()
	pkts, hook := c.enterClosedLocked(errAssocAborted, true)
	c.mu.Unlock()
	c.commit(pkts, hook)
}

func (c *Conn) underlayDown(err error) {
	c.mu.Lock()
	if c.state == stateClosed {
		c.mu.Unlock()
		return
	}
	_, hook := c.enterClosedLocked(err, false)
	c.mu.Unlock()
	c.commit(nil, hook)
}

func (c *Conn) flush(pkts [][]byte) {
	for _, p := range pkts {
		if err := c.writePacket(p); err != nil {
			c.underlayDown(err)
			return
		}
	}
}

func (c *Conn) writePacket(pkt []byte) error {
	_, err := c.pc.WriteTo(pkt, c.remote)
	return err
}

type initFields struct {
	tag    uint32
	rwnd   uint32
	out    uint16
	in     uint16
	tsn    uint32
	cookie []byte
}

func parseInit(v []byte) (initFields, bool) {
	if len(v) < 16 {
		return initFields{}, false
	}
	f := initFields{
		tag:  binary.BigEndian.Uint32(v[0:4]),
		rwnd: binary.BigEndian.Uint32(v[4:8]),
		out:  binary.BigEndian.Uint16(v[8:10]),
		in:   binary.BigEndian.Uint16(v[10:12]),
		tsn:  binary.BigEndian.Uint32(v[12:16]),
	}
	if err := walkParams(v[16:], func(typ uint16, val []byte) {
		if typ == paramStateCookie {
			f.cookie = append([]byte(nil), val...)
		}
	}); err != nil {
		return initFields{}, false
	}
	return f, true
}

func initValue(tag, rwnd uint32, out, in uint16, tsn uint32) []byte {
	b := make([]byte, 16)
	binary.BigEndian.PutUint32(b[0:4], tag)
	binary.BigEndian.PutUint32(b[4:8], rwnd)
	binary.BigEndian.PutUint16(b[8:10], out)
	binary.BigEndian.PutUint16(b[10:12], in)
	binary.BigEndian.PutUint32(b[12:16], tsn)
	return b
}
