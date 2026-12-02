// Package gateway is the home packet gateway. A tower opens one GTP session
// per PDN connection. Subscriber packets for that connection travel its
// GTP-U tunnel in both directions.
package gateway

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/TheFrozenFire/pseudo-mvno/gtp"
)

// ErrNoSession means the gateway has not accepted a session for this handset.
var ErrNoSession = errors.New("gateway has no session")

// Packet is one subscriber datagram taken out of a G-PDU.
type Packet struct {
	IMSI    string
	APN     string
	Src     net.IP
	Dst     net.IP
	Payload []byte
}

// Tunnel is one accepted PDN connection.
type Tunnel struct {
	IMSI         string
	APN          string
	UE           net.IP
	Gateway      net.IP
	QCI          uint8
	Priority     uint8
	Preempt      bool
	Vulnerable   bool
	UplinkKbps   uint32
	DownlinkKbps uint32
}

// Gateway assigns an IPv4 address on the network behind each access point
// and terminates that access point's GTP-U tunnel.
type Gateway struct {
	mu       sync.Mutex
	sessions map[string]*session
	teid     uint32
	packets  chan Packet
	stop     chan struct{}
	stopOnce sync.Once
}

type session struct {
	imsi   string
	apn    string
	ue     net.IP
	local  net.IP
	remote uint32
	own    uint32
	conn   net.Conn
	qos    gtp.BearerQoS
	ul     uint32
	dl     uint32
}

type network struct {
	gateway net.IP
	ue      net.IP
}

// The two home networks are separate. Internet traffic and IMS traffic do
// not share an address or a tunnel.
var networks = map[string]network{
	"internet": {gateway: net.IPv4(10, 8, 0, 1).To4(), ue: net.IPv4(10, 8, 0, 2).To4()},
	"ims":      {gateway: net.IPv4(10, 8, 1, 1).To4(), ue: net.IPv4(10, 8, 1, 2).To4()},
}

// New returns a gateway that serves the internet and ims access points.
func New() *Gateway {
	return &Gateway{
		sessions: map[string]*session{},
		packets:  make(chan Packet, 8),
		stop:     make(chan struct{}),
	}
}

// Close unblocks Serve. It does not close the tunnel connections.
func (g *Gateway) Close() {
	if g == nil {
		return
	}
	g.stopOnce.Do(func() { close(g.stop) })
}

// Addr is the gateway address on the internet access point.
func (g *Gateway) Addr() net.IP { return append(net.IP(nil), networks["internet"].gateway...) }

// Tunnel returns the PDN connection opened for apn.
func (g *Gateway) Tunnel(apn string) (Tunnel, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s, ok := g.sessions[apn]
	if !ok {
		return Tunnel{}, false
	}
	return Tunnel{
		IMSI: s.imsi, APN: s.apn,
		UE: append(net.IP(nil), s.ue...), Gateway: append(net.IP(nil), s.local...),
		QCI: s.qos.QCI, Priority: s.qos.Priority, Preempt: s.qos.Preempt, Vulnerable: s.qos.Vulnerable,
		UplinkKbps: s.ul, DownlinkKbps: s.dl,
	}, true
}

// Serve accepts one PDN connection on conn and then delivers its uplink
// packets to Next. A closed connection returns nil. One gateway serves one
// connection per access point.
func (g *Gateway) Serve(conn net.Conn) error {
	msg, err := gtp.Read(conn)
	if err != nil {
		return clean(err)
	}
	req, err := gtp.ParseSessionRequest(msg)
	if err != nil {
		return err
	}
	s, cause, err := g.reserve(req, conn)
	if err != nil {
		return err
	}
	if cause != gtp.CauseAccepted {
		reject := gtp.Message{
			Version: 2,
			Type:    gtp.CreateSessionResponse,
			TEID:    req.TEID,
			Seq:     msg.Seq,
			Payload: causeIE(cause),
		}
		if werr := gtp.Write(conn, reject); werr != nil {
			return werr
		}
		return nil
	}
	answer := gtp.SessionResponse{
		Cause: gtp.CauseAccepted,
		TEID:  s.own,
		Addr:  s.local,
		UE:    s.ue,
	}
	out, err := gtp.SessionResponseMessage(answer, s.remote, msg.Seq)
	if err != nil {
		g.drop(s)
		return err
	}
	if err := gtp.Write(conn, out); err != nil {
		g.drop(s)
		return err
	}
	for {
		msg, err := gtp.Read(conn)
		if err != nil {
			g.drop(s)
			return clean(err)
		}
		if msg.Version != 1 || msg.Type != gtp.GPDU || msg.TEID != s.own {
			g.drop(s)
			return fmt.Errorf("gateway: unexpected uplink teid %d type %d", msg.TEID, msg.Type)
		}
		src, dst, payload, err := gtp.ParseIPv4(msg.Payload)
		if err != nil {
			g.drop(s)
			return err
		}
		select {
		case g.packets <- Packet{IMSI: s.imsi, APN: s.apn, Src: src, Dst: dst, Payload: payload}:
		case <-g.stop:
			g.drop(s)
			return nil
		}
	}
}

func (g *Gateway) reserve(req gtp.SessionRequest, conn net.Conn) (*session, uint8, error) {
	netw, known := networks[req.APN]
	if !known {
		return nil, gtp.CauseUnknownAPN, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, exists := g.sessions[req.APN]; exists {
		return nil, gtp.CauseNoResources, nil
	}
	g.teid++
	s := &session{
		imsi:   req.IMSI,
		apn:    req.APN,
		ue:     append(net.IP(nil), netw.ue...),
		local:  append(net.IP(nil), netw.gateway...),
		remote: req.TEID,
		own:    g.teid,
		conn:   conn,
		qos:    req.QoS,
		ul:     req.UplinkKbps,
		dl:     req.DownlinkKbps,
	}
	g.sessions[req.APN] = s
	return s, gtp.CauseAccepted, nil
}

func (g *Gateway) drop(s *session) {
	g.mu.Lock()
	if g.sessions[s.apn] == s {
		delete(g.sessions, s.apn)
	}
	g.mu.Unlock()
}

// Next returns the next uplink packet from any open tunnel.
func (g *Gateway) Next(ctx context.Context) (Packet, error) {
	select {
	case p := <-g.packets:
		return p, nil
	case <-ctx.Done():
		return Packet{}, ctx.Err()
	}
}

// Send encapsulates payload as a downlink datagram on the apn tunnel.
func (g *Gateway) Send(imsi, apn string, payload []byte) error {
	g.mu.Lock()
	s := g.sessions[apn]
	if s == nil || s.imsi != imsi || s.conn == nil {
		g.mu.Unlock()
		return ErrNoSession
	}
	conn := s.conn
	local := append(net.IP(nil), s.local...)
	ue := append(net.IP(nil), s.ue...)
	remote := s.remote
	g.mu.Unlock()
	packet, err := gtp.IPv4(local, ue, payload)
	if err != nil {
		return err
	}
	return gtp.Write(conn, gtp.TPDU(remote, packet))
}

func causeIE(cause uint8) []byte {
	b := make([]byte, 6)
	b[0] = 2
	binary.BigEndian.PutUint16(b[1:3], 2)
	b[4] = cause
	return b
}

func clean(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) {
		return nil
	}
	return err
}
