// Package gateway is the home packet gateway. A tower opens a GTP session
// on a link, and subscriber packets travel that session in both directions.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/TheFrozenFire/pseudo-mvno/gtp"
)

// ErrNoSession means the gateway has not accepted a session for this IMSI.
var ErrNoSession = errors.New("gateway has no session")

// Packet is one subscriber datagram taken out of a G-PDU.
type Packet struct {
	IMSI    string
	Src     net.IP
	Dst     net.IP
	Payload []byte
}

// Gateway assigns an IPv4 address and terminates the user-plane tunnel.
type Gateway struct {
	local   net.IP
	conn    net.Conn
	session *session
	packets chan Packet
	done    chan struct{}
}

type session struct {
	imsi   string
	ue     net.IP
	remote uint32
	local  uint32
}

// New returns a gateway whose own address is 10.8.0.1. The first handset
// receives 10.8.0.2.
func New() *Gateway {
	return &Gateway{
		local:   net.IPv4(10, 8, 0, 1).To4(),
		packets: make(chan Packet, 8),
		done:    make(chan struct{}),
	}
}

// Addr is the gateway address on the user-plane network.
func (g *Gateway) Addr() net.IP { return append(net.IP(nil), g.local...) }

// Serve accepts one session on conn and then delivers uplink packets to Next.
// A closed connection returns nil.
func (g *Gateway) Serve(conn net.Conn) error {
	defer close(g.done)
	g.conn = conn
	msg, err := gtp.Read(conn)
	if err != nil {
		return clean(err)
	}
	req, err := gtp.ParseSessionRequest(msg)
	if err != nil {
		return err
	}
	s := &session{
		imsi:   req.IMSI,
		ue:     net.IPv4(10, 8, 0, 2).To4(),
		remote: req.TEID,
		local:  1,
	}
	answer := gtp.SessionResponse{
		Cause: gtp.CauseAccepted,
		TEID:  s.local,
		Addr:  g.local,
		UE:    s.ue,
	}
	out, err := gtp.SessionResponseMessage(answer, s.remote, msg.Seq)
	if err != nil {
		return err
	}
	if err := gtp.Write(conn, out); err != nil {
		return err
	}
	g.session = s
	for {
		msg, err := gtp.Read(conn)
		if err != nil {
			return clean(err)
		}
		if msg.Version != 1 || msg.Type != gtp.GPDU || msg.TEID != s.local {
			return fmt.Errorf("gateway: unexpected uplink teid %d type %d", msg.TEID, msg.Type)
		}
		src, dst, payload, err := gtp.ParseIPv4(msg.Payload)
		if err != nil {
			return err
		}
		g.packets <- Packet{IMSI: s.imsi, Src: src, Dst: dst, Payload: payload}
	}
}

// Next returns the next uplink packet.
func (g *Gateway) Next(ctx context.Context) (Packet, error) {
	select {
	case p, ok := <-g.packets:
		if !ok {
			return Packet{}, io.EOF
		}
		return p, nil
	case <-g.done:
		select {
		case p := <-g.packets:
			return p, nil
		default:
			return Packet{}, io.EOF
		}
	case <-ctx.Done():
		return Packet{}, ctx.Err()
	}
}

// Send encapsulates payload as a downlink datagram to the session's handset.
func (g *Gateway) Send(imsi string, payload []byte) error {
	s := g.session
	if s == nil || s.imsi != imsi || g.conn == nil {
		return ErrNoSession
	}
	packet, err := gtp.IPv4(g.local, s.ue, payload)
	if err != nil {
		return err
	}
	return gtp.Write(g.conn, gtp.TPDU(s.remote, packet))
}

func clean(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) {
		return nil
	}
	return err
}
