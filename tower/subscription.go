package tower

import (
	"errors"
	"fmt"

	"github.com/TheFrozenFire/pseudo-mvno/nas"
	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
)

// ErrAccessPointNotSubscribed means the handset asked for an access point
// the home subscription does not include.
var ErrAccessPointNotSubscribed = errors.New("access point is not subscribed")

// ErrNotDefaultAccessPoint means the attach asked for an access point other
// than the subscription's default.
var ErrNotDefaultAccessPoint = errors.New("access point is not the default")

// AccessPoint is one access point from the home subscription.
type AccessPoint struct {
	Name       string
	ContextID  uint32
	Default    bool
	IPv4       bool
	QCI        uint8
	Priority   uint32
	Preempt    bool
	Vulnerable bool
	Uplink     uint32
	Downlink   uint32
}

type acceptedPDN struct {
	qci        uint8
	priority   uint32
	preempt    bool
	vulnerable bool
	uplink     uint32
	downlink   uint32
	pti        byte
	ebi        byte
	isDefault  bool
}

type bandwidthAVP struct {
	Uplink   []uint32 `avp:"Max-Requested-Bandwidth-UL"`
	Downlink []uint32 `avp:"Max-Requested-Bandwidth-DL"`
}

type priorityAVP struct {
	Level         []uint32 `avp:"Priority-Level"`
	Capability    []int32  `avp:"Pre-emption-Capability"`
	Vulnerability []int32  `avp:"Pre-emption-Vulnerability"`
}

type qosAVP struct {
	QCI      []int32     `avp:"QoS-Class-Identifier"`
	Priority priorityAVP `avp:"Allocation-Retention-Priority"`
}

type apnAVP struct {
	ContextID []uint32     `avp:"Context-Identifier"`
	PDNType   []int32      `avp:"PDN-Type"`
	Name      string       `avp:"Service-Selection"`
	Dynamic   []int32      `avp:"VPLMN-Dynamic-Address-Allowed"`
	QoS       qosAVP       `avp:"EPS-Subscribed-QoS-Profile"`
	AMBR      bandwidthAVP `avp:"AMBR"`
}

type profileAVP struct {
	ContextID []uint32 `avp:"Context-Identifier"`
	All       []int32  `avp:"All-APN-Configurations-Included-Indicator"`
	APNs      []apnAVP `avp:"APN-Configuration"`
}

type subscriptionAVP struct {
	MSISDN  datatype.OctetString `avp:"MSISDN"`
	Profile profileAVP           `avp:"APN-Configuration-Profile"`
}

type ula struct {
	ResultCode uint32          `avp:"Result-Code"`
	Data       subscriptionAVP `avp:"Subscription-Data"`
}

// RequestPDN records one PDN connectivity request from the handset.
// The first request has to name the default access point.
func (t *Tower) RequestPDN(imsi string, pdu []byte) error {
	req, err := nas.ParsePDNConnectivityRequest(pdu)
	if err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	sec, ok := t.sec[imsi]
	if !ok {
		return errors.New("handset is not attached")
	}
	var point AccessPoint
	found := false
	for _, candidate := range sec.points {
		if candidate.Name == req.APN {
			point = candidate
			found = true
			break
		}
	}
	if !found {
		return ErrAccessPointNotSubscribed
	}
	if len(sec.pdn) == 0 && !point.Default {
		return ErrNotDefaultAccessPoint
	}
	if _, exists := sec.pdn[req.APN]; exists {
		return fmt.Errorf("access point %s is already requested", req.APN)
	}
	if !point.IPv4 {
		return fmt.Errorf("access point %s is not IPv4", req.APN)
	}
	sec.pdn[req.APN] = acceptedPDN{
		qci:        point.QCI,
		priority:   point.Priority,
		preempt:    point.Preempt,
		vulnerable: point.Vulnerable,
		uplink:     point.Uplink,
		downlink:   point.Downlink,
		pti:        req.PTI,
		ebi:        byte(5 + len(sec.pdn)),
		isDefault:  point.Default,
	}
	t.sec[imsi] = sec
	return nil
}

func subscriptionFromULA(m *diam.Message) (string, []AccessPoint, error) {
	var ans ula
	if err := m.Unmarshal(&ans); err != nil {
		return "", nil, err
	}
	if err := checkResult(ans.ResultCode); err != nil {
		return "", nil, err
	}
	if len(ans.Data.MSISDN) == 0 {
		return "", nil, errors.New("update location answer has no MSISDN")
	}
	points, err := accessPoints(ans.Data.Profile)
	if err != nil {
		return "", nil, err
	}
	return string(ans.Data.MSISDN), points, nil
}

func accessPoints(profile profileAVP) ([]AccessPoint, error) {
	def, err := oneU32(profile.ContextID, "profile context")
	if err != nil {
		return nil, err
	}
	all, err := oneI32(profile.All, "APN configuration indicator")
	if err != nil {
		return nil, err
	}
	if all != 0 {
		return nil, errors.New("subscription does not include every access point")
	}
	if len(profile.APNs) == 0 {
		return nil, errors.New("subscription has no access point")
	}
	points := make([]AccessPoint, 0, len(profile.APNs))
	seen := map[string]bool{}
	contexts := map[uint32]bool{}
	defaults := 0
	for _, apn := range profile.APNs {
		point, err := oneAccessPoint(apn, def)
		if err != nil {
			return nil, err
		}
		if seen[point.Name] || contexts[point.ContextID] {
			return nil, fmt.Errorf("subscription repeats %s", point.Name)
		}
		seen[point.Name] = true
		contexts[point.ContextID] = true
		if point.Default {
			defaults++
		}
		points = append(points, point)
	}
	if defaults != 1 {
		return nil, errors.New("subscription has no default access point")
	}
	return points, nil
}

func oneAccessPoint(apn apnAVP, def uint32) (AccessPoint, error) {
	id, err := oneU32(apn.ContextID, "context")
	if err != nil {
		return AccessPoint{}, err
	}
	pdn, err := oneI32(apn.PDNType, "PDN type")
	if err != nil {
		return AccessPoint{}, err
	}
	if pdn != 0 {
		return AccessPoint{}, fmt.Errorf("access point %s is not IPv4", apn.Name)
	}
	if apn.Name == "" {
		return AccessPoint{}, errors.New("access point name is missing")
	}
	dynamic, err := oneI32(apn.Dynamic, "dynamic address")
	if err != nil {
		return AccessPoint{}, err
	}
	if dynamic != 1 {
		return AccessPoint{}, fmt.Errorf("access point %s has no dynamic address", apn.Name)
	}
	qci, err := oneI32(apn.QoS.QCI, "QCI")
	if err != nil {
		return AccessPoint{}, err
	}
	if qci < 1 || qci > 255 {
		return AccessPoint{}, fmt.Errorf("access point %s QCI %d", apn.Name, qci)
	}
	priority, err := oneU32(apn.QoS.Priority.Level, "priority")
	if err != nil {
		return AccessPoint{}, err
	}
	if priority < 1 || priority > 15 {
		return AccessPoint{}, fmt.Errorf("access point %s priority %d", apn.Name, priority)
	}
	capability, err := oneI32(apn.QoS.Priority.Capability, "pre-emption capability")
	if err != nil {
		return AccessPoint{}, err
	}
	vulnerability, err := oneI32(apn.QoS.Priority.Vulnerability, "pre-emption vulnerability")
	if err != nil {
		return AccessPoint{}, err
	}
	if capability > 1 || vulnerability > 1 {
		return AccessPoint{}, fmt.Errorf("access point %s pre-emption", apn.Name)
	}
	ul, err := oneU32(apn.AMBR.Uplink, "uplink")
	if err != nil {
		return AccessPoint{}, err
	}
	dl, err := oneU32(apn.AMBR.Downlink, "downlink")
	if err != nil {
		return AccessPoint{}, err
	}
	if ul == 0 || dl == 0 || ul%1000 != 0 || dl%1000 != 0 {
		return AccessPoint{}, fmt.Errorf("access point %s bitrate", apn.Name)
	}
	return AccessPoint{
		Name:       apn.Name,
		ContextID:  id,
		Default:    id == def,
		IPv4:       true,
		QCI:        uint8(qci),
		Priority:   priority,
		Preempt:    capability == 0,
		Vulnerable: vulnerability == 0,
		Uplink:     ul,
		Downlink:   dl,
	}, nil
}

func oneU32(v []uint32, name string) (uint32, error) {
	if len(v) != 1 {
		return 0, fmt.Errorf("subscription %s is missing", name)
	}
	return v[0], nil
}

func oneI32(v []int32, name string) (int32, error) {
	if len(v) != 1 {
		return 0, fmt.Errorf("subscription %s is missing", name)
	}
	return v[0], nil
}
