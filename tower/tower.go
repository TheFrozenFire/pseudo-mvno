// Package tower is the visited network that attaches a handset to its home service.
package tower

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/TheFrozenFire/pseudo-mvno/nas"
	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/fiorix/go-diameter/v4/diam/sm"
	"github.com/fiorix/go-diameter/v4/diam/sm/smpeer"
)

const (
	vendor3GPP = 10415

	ratEUTRAN          = 1004
	ulrInitialAttach   = 1<<1 | 1<<5
	authSessionNoState = 1
	vectorsRequested   = 1
	immediateResponse  = 1
)

// ErrUnknownSubscriber is returned when the home service has no record for the IMSI.
var ErrUnknownSubscriber = errors.New("unknown subscriber")

// ErrMACFailure is returned when the eUICC rejects the authentication token.
var ErrMACFailure = errors.New("mac failure")

// ErrSynchFailure is returned when the sequence numbers still disagree after re-synchronisation.
var ErrSynchFailure = errors.New("synchronisation failure")

// ErrNonEPSAuthentication is returned when the challenge is not an EPS challenge.
var ErrNonEPSAuthentication = errors.New("non-EPS authentication unacceptable")

// ErrAuthenticationRejected is returned when the card's response does not match the expected response.
var ErrAuthenticationRejected = errors.New("authentication rejected")

// UE is the handset at the NAS end of this tower.
type UE = nas.UE

type epsSecurity struct {
	kasme  []byte
	msisdn string
	points []AccessPoint
	pdn    map[string]acceptedPDN
}

// Tower is one visited MME. It speaks Diameter to the home service.
type Tower struct {
	Host        string
	Realm       string
	VisitedPLMN []byte

	mu      sync.Mutex
	closed  bool
	conn    diam.Conn
	seq     uint64
	waiters map[string]chan *diam.Message
	plmn    []byte
	sec     map[string]epsSecurity
	data    map[planeKey]*dataPlane
}

// Connect completes the capabilities exchange on conn. conn is the side of the link
// facing the home service.
func (t *Tower) Connect(conn net.Conn) error {
	if t.Host == "" || t.Realm == "" {
		return errors.New("tower host and realm are required")
	}
	if len(t.VisitedPLMN) != 3 {
		return fmt.Errorf("visited PLMN is %d bytes", len(t.VisitedPLMN))
	}
	t.mu.Lock()
	if t.conn != nil {
		t.mu.Unlock()
		return errors.New("tower is already connected")
	}
	t.mu.Unlock()

	settings := &sm.Settings{
		OriginHost:      datatype.DiameterIdentity(t.Host),
		OriginRealm:     datatype.DiameterIdentity(t.Realm),
		VendorID:        vendor3GPP,
		ProductName:     "pseudo-mvno-mme",
		OriginStateID:   1,
		HostIPAddresses: []datatype.Address{datatype.Address(net.ParseIP("127.0.0.1").To4())},
		Dict:            dict.Default,
	}
	mux := sm.New(settings)
	mux.HandleIdx(
		diam.CommandIndex{AppID: diam.TGPP_S6A_APP_ID, Code: diam.AuthenticationInformation, Request: false},
		diam.HandlerFunc(t.deliver),
	)
	mux.HandleIdx(
		diam.CommandIndex{AppID: diam.TGPP_S6A_APP_ID, Code: diam.UpdateLocation, Request: false},
		diam.HandlerFunc(t.deliver),
	)
	cli := &sm.Client{
		Dict:           dict.Default,
		Handler:        mux,
		MaxRetransmits: 0,
		SupportedVendorID: []*diam.AVP{
			diam.NewAVP(avp.SupportedVendorID, avp.Mbit, 0, datatype.Unsigned32(vendor3GPP)),
		},
		VendorSpecificApplicationID: []*diam.AVP{
			diam.NewAVP(avp.VendorSpecificApplicationID, avp.Mbit, 0, &diam.GroupedAVP{
				AVP: []*diam.AVP{
					diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(vendor3GPP)),
					diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(diam.TGPP_S6A_APP_ID)),
				},
			}),
		},
	}
	c, err := cli.NewConn(conn, conn.RemoteAddr().String())
	if err != nil {
		return err
	}
	t.mu.Lock()
	t.conn = c
	t.waiters = make(map[string]chan *diam.Message)
	t.sec = make(map[string]epsSecurity)
	t.data = make(map[planeKey]*dataPlane)
	t.plmn = append([]byte(nil), t.VisitedPLMN...)
	t.mu.Unlock()
	return nil
}

// Close closes the Diameter connection and the user-plane sessions.
func (t *Tower) Close() {
	t.mu.Lock()
	t.closed = true
	c := t.conn
	t.conn = nil
	planes := t.data
	t.data = map[planeKey]*dataPlane{}
	t.mu.Unlock()
	if c != nil {
		c.Close()
	}
	for _, d := range planes {
		_ = d.conn.Close()
	}
}

// ServingPLMN is the visited network identity the handset uses while it is here.
func (t *Tower) ServingPLMN() []byte {
	return append([]byte(nil), t.VisitedPLMN...)
}

// Attach authenticates ue and, once the card's response matches, records this tower as its location.
func (t *Tower) Attach(ctx context.Context, ue UE) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	imsi, err := ue.IMSI()
	if err != nil {
		return err
	}
	t.mu.Lock()
	c := t.conn
	t.mu.Unlock()
	if c == nil {
		return errors.New("tower is not connected")
	}
	meta, ok := smpeer.FromContext(c.Context())
	if !ok {
		return errors.New("home peer identity is missing")
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			c.Close()
		case <-done:
		}
	}()

	vector, err := t.authentication(ctx, c, meta, imsi, nil)
	if err != nil {
		return err
	}
	var kasme []byte
	for attempt := 0; attempt < 2; attempt++ {
		request, err := nas.AuthenticationRequest(0, vector.RAND, vector.AUTN)
		if err != nil {
			return err
		}
		response, err := ue.NAS(request)
		if err != nil {
			return err
		}
		if res, ok, err := authenticationResponse(response); err != nil {
			return err
		} else if ok {
			if subtle.ConstantTimeCompare(res, vector.XRES) != 1 {
				return ErrAuthenticationRejected
			}
			kasme = vector.KASME
			break
		}
		cause, auts, err := nas.ParseAuthenticationFailure(response)
		if err != nil {
			return err
		}
		switch cause {
		case nas.CauseMACFailure:
			return ErrMACFailure
		case nas.CauseNonEPSAuthenticationUnacceptable:
			return ErrNonEPSAuthentication
		case nas.CauseSynchFailure:
			if attempt == 1 {
				return ErrSynchFailure
			}
			vector, err = t.authentication(ctx, c, meta, imsi, append(append([]byte{}, vector.RAND...), auts...))
			if err != nil {
				return err
			}
		default:
			return fmt.Errorf("EMM cause %d", cause)
		}
	}
	if kasme == nil {
		return ErrSynchFailure
	}

	ulaMsg, err := t.exchange(ctx, c, meta, diam.UpdateLocation, imsi, func(m *diam.Message) {
		m.NewAVP(avp.RATType, avp.Mbit, vendor3GPP, datatype.Enumerated(ratEUTRAN))
		m.NewAVP(avp.ULRFlags, avp.Mbit, vendor3GPP, datatype.Unsigned32(ulrInitialAttach))
		m.NewAVP(avp.VisitedPLMNID, avp.Mbit, vendor3GPP, datatype.OctetString(t.plmn))
	})
	if err != nil {
		return err
	}
	msisdn, points, err := subscriptionFromULA(ulaMsg)
	if err != nil {
		return err
	}
	t.mu.Lock()
	t.sec[imsi] = epsSecurity{
		kasme:  append([]byte(nil), kasme...),
		msisdn: msisdn,
		points: points,
		pdn:    map[string]acceptedPDN{},
	}
	t.mu.Unlock()
	return nil
}

// KASME returns the ASME key this tower derived for imsi.
func (t *Tower) KASME(imsi string) ([]byte, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	sec, ok := t.sec[imsi]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), sec.kasme...), true
}

// Requested returns the access-point names the handset has asked to connect, in order.
func (t *Tower) Requested(imsi string) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	sec, ok := t.sec[imsi]
	if !ok {
		return nil
	}
	names := make([]string, 0, len(sec.pdn))
	for name := range sec.pdn {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// Subscription returns the access points the home service sent for imsi.
func (t *Tower) Subscription(imsi string) ([]AccessPoint, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	sec, ok := t.sec[imsi]
	if !ok || len(sec.points) == 0 {
		return nil, false
	}
	return append([]AccessPoint(nil), sec.points...), true
}

// MSISDN returns the directory number the home service sent for imsi.
func (t *Tower) MSISDN(imsi string) (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	sec, ok := t.sec[imsi]
	if !ok {
		return "", false
	}
	return sec.msisdn, true
}

func (t *Tower) authentication(ctx context.Context, c diam.Conn, meta *smpeer.Metadata, imsi string, resync []byte) (vector, error) {
	msg, err := t.exchange(ctx, c, meta, diam.AuthenticationInformation, imsi, func(m *diam.Message) {
		m.NewAVP(avp.VisitedPLMNID, avp.Mbit, vendor3GPP, datatype.OctetString(t.plmn))
		info := []*diam.AVP{
			diam.NewAVP(avp.NumberOfRequestedVectors, avp.Mbit, vendor3GPP, datatype.Unsigned32(vectorsRequested)),
			diam.NewAVP(avp.ImmediateResponsePreferred, avp.Mbit, vendor3GPP, datatype.Unsigned32(immediateResponse)),
		}
		if len(resync) != 0 {
			info = append(info, diam.NewAVP(avp.ResynchronizationInfo, avp.Mbit, vendor3GPP, datatype.OctetString(resync)))
		}
		m.NewAVP(avp.RequestedEUTRANAuthenticationInfo, avp.Mbit, vendor3GPP, &diam.GroupedAVP{AVP: info})
	})
	if err != nil {
		return vector{}, err
	}
	return vectorFromAIA(msg)
}

func authenticationResponse(pdu []byte) (res []byte, ok bool, err error) {
	if len(pdu) >= 2 && pdu[1] == 0x53 {
		res, err = nas.ParseAuthenticationResponse(pdu)
		return res, err == nil, err
	}
	return nil, false, nil
}

func (t *Tower) exchange(ctx context.Context, c diam.Conn, meta *smpeer.Metadata, cmd uint32, imsi string, extra func(*diam.Message)) (*diam.Message, error) {
	sid := t.sessionID()
	ch, err := t.arm(sid)
	if err != nil {
		return nil, err
	}
	defer t.disarm(sid)

	m := diam.NewRequest(cmd, diam.TGPP_S6A_APP_ID, dict.Default)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sid))
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(t.Host))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(t.Realm))
	m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, meta.OriginRealm)
	m.NewAVP(avp.DestinationHost, avp.Mbit, 0, meta.OriginHost)
	m.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(imsi))
	m.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(authSessionNoState))
	extra(m)
	if _, err := m.WriteTo(c); err != nil {
		return nil, err
	}
	return t.recv(ctx, c, ch)
}

func (t *Tower) arm(sid string) (chan *diam.Message, error) {
	ch := make(chan *diam.Message, 1)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.waiters == nil {
		return nil, errors.New("tower is not connected")
	}
	t.waiters[sid] = ch
	return ch, nil
}

func (t *Tower) disarm(sid string) {
	t.mu.Lock()
	delete(t.waiters, sid)
	t.mu.Unlock()
}

func (t *Tower) sessionID() string {
	t.mu.Lock()
	t.seq++
	n := t.seq
	t.mu.Unlock()
	return fmt.Sprintf("%s;%d;%d", t.Host, time.Now().Unix(), n)
}

func (t *Tower) deliver(c diam.Conn, m *diam.Message) {
	var hdr struct {
		SessionID string `avp:"Session-Id"`
	}
	if err := m.Unmarshal(&hdr); err != nil {
		return
	}
	t.mu.Lock()
	ch := t.waiters[hdr.SessionID]
	t.mu.Unlock()
	if ch == nil {
		return
	}
	select {
	case ch <- m:
	default:
	}
}

func (t *Tower) recv(ctx context.Context, c diam.Conn, ch <-chan *diam.Message) (*diam.Message, error) {
	var closed <-chan struct{}
	if n, ok := c.(diam.CloseNotifier); ok {
		closed = n.CloseNotify()
	}
	select {
	case m := <-ch:
		return m, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-closed:
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, net.ErrClosed
	}
}

type eutranVector struct {
	RAND  datatype.OctetString `avp:"RAND"`
	XRES  datatype.OctetString `avp:"XRES"`
	AUTN  datatype.OctetString `avp:"AUTN"`
	KASME datatype.OctetString `avp:"KASME"`
}

type authenticationInfo struct {
	Vector eutranVector `avp:"E-UTRAN-Vector"`
}

type aia struct {
	ResultCode uint32               `avp:"Result-Code"`
	Infos      []authenticationInfo `avp:"Authentication-Info"`
}

type vector struct {
	RAND  []byte
	XRES  []byte
	AUTN  []byte
	KASME []byte
}

func vectorFromAIA(m *diam.Message) (vector, error) {
	var ans aia
	if err := m.Unmarshal(&ans); err != nil {
		return vector{}, err
	}
	if err := checkResult(ans.ResultCode); err != nil {
		return vector{}, err
	}
	if len(ans.Infos) == 0 {
		return vector{}, errors.New("authentication answer has no vector")
	}
	v := ans.Infos[0].Vector
	if len(v.RAND) != 16 || len(v.XRES) == 0 || len(v.AUTN) != 16 || len(v.KASME) != 32 {
		return vector{}, errors.New("authentication answer has no vector")
	}
	return vector{
		RAND:  append([]byte(nil), v.RAND...),
		XRES:  append([]byte(nil), v.XRES...),
		AUTN:  append([]byte(nil), v.AUTN...),
		KASME: append([]byte(nil), v.KASME...),
	}, nil
}

func checkResult(code uint32) error {
	switch code {
	case diam.Success:
		return nil
	case diam.UnknownUser:
		return ErrUnknownSubscriber
	case 0:
		return errors.New("answer has no result code")
	default:
		return fmt.Errorf("diameter result code %d", code)
	}
}
