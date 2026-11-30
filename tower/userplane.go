package tower

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/TheFrozenFire/pseudo-mvno/gtp"
)

// ErrNoUserPlane means OpenUserPlane has not completed for this handset.
var ErrNoUserPlane = errors.New("user plane is not open")

type dataPlane struct {
	conn   net.Conn
	imsi   string
	local  uint32
	remote uint32
	ue     net.IP
	resp   chan gtp.Message
	down   chan []byte
	done   chan struct{}

	mu  sync.Mutex
	err error
}

// OpenUserPlane opens a GTP session for imsi on conn and returns the
// address the gateway assigned. apn is the access point from the attach.
func (t *Tower) OpenUserPlane(ctx context.Context, conn net.Conn, imsi, apn string) (net.IP, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if conn == nil {
		return nil, errors.New("user plane connection is required")
	}
	t.mu.Lock()
	if t.data != nil {
		t.mu.Unlock()
		return nil, errors.New("user plane is already open")
	}
	d := &dataPlane{
		conn:  conn,
		imsi:  imsi,
		local: 1,
		resp:  make(chan gtp.Message, 1),
		down:  make(chan []byte, 8),
		done:  make(chan struct{}),
	}
	t.data = d
	t.mu.Unlock()

	go d.read()
	req, err := gtp.SessionRequestMessage(gtp.SessionRequest{
		IMSI: imsi,
		APN:  apn,
		TEID: d.local,
		Addr: net.IPv4(127, 0, 0, 1),
	}, 1)
	if err != nil {
		t.abortUserPlane(d, err)
		return nil, err
	}
	if err := gtp.Write(conn, req); err != nil {
		t.abortUserPlane(d, err)
		return nil, err
	}
	var msg gtp.Message
	select {
	case msg = <-d.resp:
	case <-d.done:
		return nil, d.getErr()
	case <-ctx.Done():
		t.abortUserPlane(d, ctx.Err())
		return nil, ctx.Err()
	}
	answer, err := gtp.ParseSessionResponse(msg)
	if err != nil {
		t.abortUserPlane(d, err)
		return nil, err
	}
	if msg.TEID != d.local || msg.Seq != 1 {
		err := errors.New("create session response does not match the request")
		t.abortUserPlane(d, err)
		return nil, err
	}
	if answer.Cause != gtp.CauseAccepted {
		err := fmt.Errorf("create session cause %d", answer.Cause)
		t.abortUserPlane(d, err)
		return nil, err
	}
	d.remote = answer.TEID
	d.ue = append(net.IP(nil), answer.UE...)
	return append(net.IP(nil), d.ue...), nil
}

// SendUser encapsulates payload from the handset to dst.
func (t *Tower) SendUser(imsi string, dst net.IP, payload []byte) error {
	d := t.userPlane(imsi)
	if d == nil {
		return ErrNoUserPlane
	}
	packet, err := gtp.IPv4(d.ue, dst, payload)
	if err != nil {
		return err
	}
	return gtp.Write(d.conn, gtp.TPDU(d.remote, packet))
}

// ReceiveUser returns the next downlink payload for imsi.
func (t *Tower) ReceiveUser(ctx context.Context, imsi string) ([]byte, error) {
	d := t.userPlane(imsi)
	if d == nil {
		return nil, ErrNoUserPlane
	}
	select {
	case p, ok := <-d.down:
		if !ok {
			return nil, d.getErr()
		}
		return p, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (t *Tower) userPlane(imsi string) *dataPlane {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.data == nil || t.data.imsi != imsi {
		return nil
	}
	return t.data
}

func (t *Tower) abortUserPlane(d *dataPlane, err error) {
	d.fail(err)
	_ = d.conn.Close()
	<-d.done
	t.mu.Lock()
	if t.data == d {
		t.data = nil
	}
	t.mu.Unlock()
}

func (d *dataPlane) read() {
	defer close(d.done)
	defer close(d.down)
	for {
		msg, err := gtp.Read(d.conn)
		if err != nil {
			d.fail(err)
			return
		}
		if msg.Version == 2 && msg.Type == gtp.CreateSessionResponse {
			d.resp <- msg
			continue
		}
		if msg.Version != 1 || msg.Type != gtp.GPDU || msg.TEID != d.local {
			d.fail(fmt.Errorf("tower: unexpected downlink teid %d type %d", msg.TEID, msg.Type))
			return
		}
		_, dst, payload, err := gtp.ParseIPv4(msg.Payload)
		if err != nil {
			d.fail(err)
			return
		}
		if d.ue != nil && !dst.Equal(d.ue) {
			d.fail(fmt.Errorf("tower: downlink addressed to %s", dst))
			return
		}
		d.down <- payload
	}
}

func (d *dataPlane) fail(err error) {
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) {
		err = io.EOF
	}
	d.mu.Lock()
	if d.err == nil {
		d.err = err
	}
	d.mu.Unlock()
}

func (d *dataPlane) getErr() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.err == nil {
		return io.EOF
	}
	return d.err
}
