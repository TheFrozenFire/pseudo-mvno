package tower

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/TheFrozenFire/pseudo-mvno/gtp"
	"github.com/TheFrozenFire/pseudo-mvno/nas"
)

// ErrNoUserPlane means the handset has no confirmed tunnel for this access point.
var ErrNoUserPlane = errors.New("user plane is not open")

type planeKey struct {
	imsi string
	apn  string
}

type dataPlane struct {
	conn      net.Conn
	key       planeKey
	local     uint32
	remote    uint32
	ue        net.IP
	isDefault bool
	confirmed bool
	resp      chan gtp.Message
	down      chan []byte
	done      chan struct{}
	stop      chan struct{}

	stopOnce sync.Once
	mu       sync.Mutex
	err      error
}

var errClosed = errors.New("tower is closed")

// OpenUserPlane opens the GTP-U tunnel for a PDN connection the handset has
// already requested. The returned NAS message is the activate default bearer
// request, which the handset accepts with ConfirmBearer.
func (t *Tower) OpenUserPlane(ctx context.Context, conn net.Conn, imsi, apn string) (net.IP, []byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if conn == nil {
		return nil, nil, errors.New("user plane connection is required")
	}
	pdn, err := t.requested(imsi, apn)
	if err != nil {
		return nil, nil, err
	}
	key := planeKey{imsi: imsi, apn: apn}
	d := &dataPlane{
		conn:      conn,
		key:       key,
		local:     1,
		isDefault: pdn.isDefault,
		resp:      make(chan gtp.Message, 1),
		down:      make(chan []byte, 8),
		done:      make(chan struct{}),
		stop:      make(chan struct{}),
	}
	go d.read()
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		t.abortUserPlane(d, errClosed)
		return nil, nil, errClosed
	}
	if t.data == nil {
		t.data = map[planeKey]*dataPlane{}
	}
	if t.data[key] != nil {
		t.mu.Unlock()
		err := fmt.Errorf("user plane for %s is already open", apn)
		t.abortUserPlane(d, err)
		return nil, nil, err
	}
	t.data[key] = d
	t.mu.Unlock()
	req, err := gtp.SessionRequestMessage(gtp.SessionRequest{
		IMSI: imsi,
		APN:  apn,
		TEID: d.local,
		Addr: net.IPv4(127, 0, 0, 1),
		QoS: gtp.BearerQoS{
			QCI:        pdn.qci,
			Priority:   uint8(pdn.priority),
			Preempt:    pdn.preempt,
			Vulnerable: pdn.vulnerable,
		},
		UplinkKbps:   pdn.uplink / 1000,
		DownlinkKbps: pdn.downlink / 1000,
	}, 1)
	if err != nil {
		t.abortUserPlane(d, err)
		return nil, nil, err
	}
	if err := gtp.Write(conn, req); err != nil {
		t.abortUserPlane(d, err)
		return nil, nil, err
	}
	var msg gtp.Message
	select {
	case msg = <-d.resp:
	case <-d.done:
		return nil, nil, d.getErr()
	case <-ctx.Done():
		t.abortUserPlane(d, ctx.Err())
		return nil, nil, ctx.Err()
	}
	answer, err := gtp.ParseSessionResponse(msg)
	if err != nil {
		t.abortUserPlane(d, err)
		return nil, nil, err
	}
	if msg.TEID != d.local || msg.Seq != 1 {
		err := errors.New("create session response does not match the request")
		t.abortUserPlane(d, err)
		return nil, nil, err
	}
	if answer.Cause != gtp.CauseAccepted {
		err := fmt.Errorf("create session cause %d", answer.Cause)
		t.abortUserPlane(d, err)
		return nil, nil, err
	}
	d.mu.Lock()
	d.remote = answer.TEID
	d.ue = append(net.IP(nil), answer.UE...)
	ue := append(net.IP(nil), d.ue...)
	d.mu.Unlock()
	activate, err := nas.ActivateDefaultBearerRequest(pdn.ebi, pdn.pti, pdn.qci, apn, ue)
	if err != nil {
		t.abortUserPlane(d, err)
		return nil, nil, err
	}
	return ue, activate, nil
}

// ConfirmBearer records the handset's acceptance of the default bearer.
func (t *Tower) ConfirmBearer(imsi, apn string, pdu []byte) error {
	id, pti, err := nas.ParseActivateDefaultBearerAccept(pdu)
	if err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return errClosed
	}
	sec, ok := t.sec[imsi]
	if !ok {
		return errors.New("handset is not attached")
	}
	pdn, ok := sec.pdn[apn]
	if !ok || pdn.ebi != id || pdn.pti != pti {
		return errors.New("bearer accept does not match the request")
	}
	d := t.data[planeKey{imsi: imsi, apn: apn}]
	if d == nil {
		return ErrNoUserPlane
	}
	d.confirmed = true
	return nil
}

// CloseSession tears down one GTP-U tunnel.
func (t *Tower) CloseSession(imsi, apn string) {
	t.mu.Lock()
	d := t.data[planeKey{imsi: imsi, apn: apn}]
	t.mu.Unlock()
	if d == nil {
		return
	}
	t.abortUserPlane(d, io.EOF)
}

// SendUser encapsulates payload from the handset to dst.
// A destination on an access point's own network uses that tunnel. Any other
// destination uses the default access point.
func (t *Tower) SendUser(imsi string, dst net.IP, payload []byte) error {
	t.mu.Lock()
	closed := t.closed
	t.mu.Unlock()
	if closed {
		return errClosed
	}
	d := t.route(imsi, dst)
	if d == nil {
		return ErrNoUserPlane
	}
	packet, err := gtp.IPv4(d.ue, dst, payload)
	if err != nil {
		return err
	}
	return gtp.Write(d.conn, gtp.TPDU(d.remote, packet))
}

// ReceiveUser returns the next downlink payload for imsi on apn.
func (t *Tower) ReceiveUser(ctx context.Context, imsi, apn string) ([]byte, error) {
	d := t.confirmed(imsi, apn)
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

func (t *Tower) requested(imsi, apn string) (acceptedPDN, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	sec, ok := t.sec[imsi]
	if !ok {
		return acceptedPDN{}, errors.New("handset is not attached")
	}
	pdn, ok := sec.pdn[apn]
	if !ok {
		return acceptedPDN{}, fmt.Errorf("access point %s was not requested", apn)
	}
	if pdn.priority > 15 {
		return acceptedPDN{}, fmt.Errorf("access point %s priority %d", apn, pdn.priority)
	}
	return pdn, nil
}

func (t *Tower) route(imsi string, dst net.IP) *dataPlane {
	t.mu.Lock()
	defer t.mu.Unlock()
	var fallback *dataPlane
	for key, d := range t.data {
		d.mu.Lock()
		ue := append(net.IP(nil), d.ue...)
		d.mu.Unlock()
		if key.imsi != imsi || !d.confirmed || ue == nil {
			continue
		}
		if sameNetwork(ue, dst) {
			return d
		}
		if d.isDefault {
			fallback = d
		}
	}
	return fallback
}

func (t *Tower) confirmed(imsi, apn string) *dataPlane {
	t.mu.Lock()
	defer t.mu.Unlock()
	d := t.data[planeKey{imsi: imsi, apn: apn}]
	if d == nil || !d.confirmed {
		return nil
	}
	return d
}

func sameNetwork(ue, dst net.IP) bool {
	u := ue.To4()
	d := dst.To4()
	if u == nil || d == nil {
		return false
	}
	return u[0] == d[0] && u[1] == d[1] && u[2] == d[2]
}

func (t *Tower) abortUserPlane(d *dataPlane, err error) {
	d.fail(err)
	d.halt()
	_ = d.conn.Close()
	<-d.done
	t.mu.Lock()
	if t.data[d.key] == d {
		delete(t.data, d.key)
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
			if !send(d.resp, msg, d.stop) {
				return
			}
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
		d.mu.Lock()
		ue := append(net.IP(nil), d.ue...)
		d.mu.Unlock()
		if ue != nil && !dst.Equal(ue) {
			d.fail(fmt.Errorf("tower: downlink addressed to %s", dst))
			return
		}
		if !send(d.down, payload, d.stop) {
			return
		}
	}
}

func (d *dataPlane) halt() {
	d.stopOnce.Do(func() { close(d.stop) })
}

func send[T any](ch chan T, v T, stop <-chan struct{}) bool {
	select {
	case ch <- v:
		return true
	case <-stop:
		return false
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
