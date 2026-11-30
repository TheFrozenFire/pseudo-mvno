package home

import (
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/fiorix/go-diameter/v4/diam/sm"
)

const (
	vendor3GPP = 10415

	authSessionNoState = 1
	serviceGranted     = 0
	allAPNsIncluded    = 0
	pdnIPv4            = 0
	ulaSeparationBit   = 1
)

// Service answers Authentication-Information and Update-Location for its subscribers.
type Service struct {
	host  datatype.DiameterIdentity
	realm datatype.DiameterIdentity

	mux *sm.StateMachine
	srv *diam.Server

	mu       sync.Mutex
	subs     map[string]*record
	location map[string]string
}

// New stores a copy of each subscriber. host and realm are the Origin-Host and Origin-Realm
// this service sends.
func New(host, realm string, subs []Subscriber) (*Service, error) {
	if host == "" || realm == "" {
		return nil, errors.New("home host and realm are required")
	}
	stored := make(map[string]*record, len(subs))
	for _, sub := range subs {
		if err := validateSubscriber(sub); err != nil {
			return nil, err
		}
		if _, ok := stored[sub.IMSI]; ok {
			return nil, fmt.Errorf("duplicate IMSI %s", sub.IMSI)
		}
		stored[sub.IMSI] = newRecord(sub)
	}
	settings := &sm.Settings{
		OriginHost:      datatype.DiameterIdentity(host),
		OriginRealm:     datatype.DiameterIdentity(realm),
		VendorID:        vendor3GPP,
		ProductName:     "pseudo-mvno-hss",
		OriginStateID:   1,
		HostIPAddresses: []datatype.Address{datatype.Address(net.ParseIP("127.0.0.1").To4())},
		Dict:            dict.Default,
	}
	mux := sm.New(settings)
	svc := &Service{
		host:     settings.OriginHost,
		realm:    settings.OriginRealm,
		mux:      mux,
		subs:     stored,
		location: make(map[string]string),
	}
	mux.HandleIdx(
		diam.CommandIndex{AppID: diam.TGPP_S6A_APP_ID, Code: diam.AuthenticationInformation, Request: true},
		diam.HandlerFunc(svc.handleAIR),
	)
	mux.HandleIdx(
		diam.CommandIndex{AppID: diam.TGPP_S6A_APP_ID, Code: diam.UpdateLocation, Request: true},
		diam.HandlerFunc(svc.handleULR),
	)
	svc.srv = &diam.Server{Handler: mux, Dict: dict.Default}
	return svc, nil
}

// Serve accepts the listener until Close. A closed server returns a nil error.
func (s *Service) Serve(l net.Listener) error {
	err := s.srv.Serve(l)
	if errors.Is(err, diam.ErrServerClosed) {
		return nil
	}
	return err
}

// Close stops Serve.
func (s *Service) Close() error {
	return s.srv.Close()
}

// Location returns the Origin-Host recorded for imsi after a successful Update-Location.
func (s *Service) Location(imsi string) (host string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	host, ok = s.location[imsi]
	return host, ok
}

type requestedEUTRAN struct {
	Resync datatype.OctetString `avp:"Re-synchronization-Info"`
}

type air struct {
	SessionID   datatype.UTF8String  `avp:"Session-Id"`
	UserName    datatype.UTF8String  `avp:"User-Name"`
	VisitedPLMN datatype.OctetString `avp:"Visited-PLMN-Id"`
	Requested   requestedEUTRAN      `avp:"Requested-EUTRAN-Authentication-Info"`
}

func (s *Service) handleAIR(c diam.Conn, m *diam.Message) {
	var req air
	if err := m.Unmarshal(&req); err != nil {
		s.writeAnswer(c, m, diam.UnableToComply, sessionOf(m), nil)
		return
	}
	imsi := string(req.UserName)
	s.mu.Lock()
	_, ok := s.subs[imsi]
	s.mu.Unlock()
	if !ok {
		s.writeAnswer(c, m, diam.UnknownUser, req.SessionID, nil)
		return
	}
	if len(req.VisitedPLMN) != 3 {
		s.writeAnswer(c, m, diam.UnableToComply, req.SessionID, nil)
		return
	}
	randB, xres, autn, kasme, err := s.challenge(imsi, []byte(req.VisitedPLMN), []byte(req.Requested.Resync))
	if err != nil {
		s.writeAnswer(c, m, diam.UnableToComply, req.SessionID, nil)
		return
	}
	s.writeAnswer(c, m, diam.Success, req.SessionID, func(a *diam.Message) {
		a.NewAVP(avp.AuthenticationInfo, avp.Mbit, vendor3GPP, &diam.GroupedAVP{
			AVP: []*diam.AVP{
				diam.NewAVP(avp.EUTRANVector, avp.Mbit, vendor3GPP, &diam.GroupedAVP{
					AVP: []*diam.AVP{
						diam.NewAVP(avp.RAND, avp.Mbit, vendor3GPP, datatype.OctetString(randB)),
						diam.NewAVP(avp.XRES, avp.Mbit, vendor3GPP, datatype.OctetString(xres)),
						diam.NewAVP(avp.AUTN, avp.Mbit, vendor3GPP, datatype.OctetString(autn)),
						diam.NewAVP(avp.KASME, avp.Mbit, vendor3GPP, datatype.OctetString(kasme)),
					},
				}),
			},
		})
	})
}

type ulr struct {
	SessionID  datatype.UTF8String       `avp:"Session-Id"`
	OriginHost datatype.DiameterIdentity `avp:"Origin-Host"`
	UserName   datatype.UTF8String       `avp:"User-Name"`
}

func (s *Service) handleULR(c diam.Conn, m *diam.Message) {
	var req ulr
	if err := m.Unmarshal(&req); err != nil {
		s.writeAnswer(c, m, diam.UnableToComply, sessionOf(m), nil)
		return
	}
	imsi := string(req.UserName)
	s.mu.Lock()
	rec, ok := s.subs[imsi]
	if ok {
		s.location[imsi] = string(req.OriginHost)
	}
	var msisdn string
	if ok {
		msisdn = rec.msisdn
	}
	s.mu.Unlock()
	if !ok {
		s.writeAnswer(c, m, diam.UnknownUser, req.SessionID, nil)
		return
	}
	s.writeAnswer(c, m, diam.Success, req.SessionID, func(a *diam.Message) {
		a.NewAVP(avp.ULAFlags, avp.Mbit, vendor3GPP, datatype.Unsigned32(ulaSeparationBit))
		a.NewAVP(avp.SubscriptionData, avp.Mbit, vendor3GPP, &diam.GroupedAVP{
			AVP: []*diam.AVP{
				diam.NewAVP(avp.MSISDN, avp.Mbit, vendor3GPP, datatype.OctetString(msisdn)),
				diam.NewAVP(avp.SubscriberStatus, avp.Mbit, vendor3GPP, datatype.Enumerated(serviceGranted)),
				diam.NewAVP(avp.APNConfigurationProfile, avp.Mbit, vendor3GPP, &diam.GroupedAVP{
					AVP: []*diam.AVP{
						diam.NewAVP(avp.ContextIdentifier, avp.Mbit, vendor3GPP, datatype.Unsigned32(1)),
						diam.NewAVP(avp.AllAPNConfigurationsIncludedIndicator, avp.Mbit, vendor3GPP, datatype.Enumerated(allAPNsIncluded)),
						diam.NewAVP(avp.APNConfiguration, avp.Mbit, vendor3GPP, &diam.GroupedAVP{
							AVP: []*diam.AVP{
								diam.NewAVP(avp.ContextIdentifier, avp.Mbit, vendor3GPP, datatype.Unsigned32(1)),
								diam.NewAVP(avp.PDNType, avp.Mbit, vendor3GPP, datatype.Enumerated(pdnIPv4)),
								diam.NewAVP(avp.ServiceSelection, avp.Mbit, vendor3GPP, datatype.UTF8String("internet")),
							},
						}),
					},
				}),
			},
		})
	})
}

func (s *Service) writeAnswer(c diam.Conn, m *diam.Message, code uint32, session datatype.Type, extra func(*diam.Message)) {
	a := m.Answer(code)
	a.InsertAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, session))
	a.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(authSessionNoState))
	a.NewAVP(avp.OriginHost, avp.Mbit, 0, s.host)
	a.NewAVP(avp.OriginRealm, avp.Mbit, 0, s.realm)
	a.NewAVP(avp.OriginStateID, avp.Mbit, 0, datatype.Unsigned32(1))
	if extra != nil {
		extra(a)
	}
	_, _ = a.WriteTo(c)
}

func sessionOf(m *diam.Message) datatype.Type {
	found, err := m.FindAVP(avp.SessionID, 0)
	if err != nil || found == nil {
		return datatype.UTF8String("")
	}
	return found.Data
}
