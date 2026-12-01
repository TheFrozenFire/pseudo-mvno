package home

import (
	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
)

const (
	allAPNsIncluded = 0
	pdnIPv4         = 0

	// PDN type, QCI, and ARP priority are the subscribed values from TS 23.203
	// and TS 29.272. Internet is the default non-GBR bearer. IMS signaling is
	// the bearer the handset keeps up, and its ARP priority lets it pre-empt.
	contextInternet = 1
	contextIMS      = 2
	qciInternet     = 9
	qciIMS          = 5
	arpInternet     = 9
	arpIMS          = 1

	preemptDisabled = 1
	preemptEnabled  = 0
	vulnEnabled     = 0
	vulnDisabled    = 1

	dynamicAddressAllowed = 1

	// Aggregate bit rates are bits per second, as AMBR is encoded in S6a.
	internetUplink   = 50_000_000
	internetDownlink = 150_000_000
	imsBitrate       = 1_000_000
)

func subscriptionData(msisdn string) *diam.AVP {
	return diam.NewAVP(avp.SubscriptionData, avp.Mbit, vendor3GPP, &diam.GroupedAVP{
		AVP: []*diam.AVP{
			diam.NewAVP(avp.MSISDN, avp.Mbit, vendor3GPP, datatype.OctetString(msisdn)),
			diam.NewAVP(avp.SubscriberStatus, avp.Mbit, vendor3GPP, datatype.Enumerated(serviceGranted)),
			accessPointProfile(),
		},
	})
}

func accessPointProfile() *diam.AVP {
	return diam.NewAVP(avp.APNConfigurationProfile, avp.Mbit, vendor3GPP, &diam.GroupedAVP{
		AVP: []*diam.AVP{
			diam.NewAVP(avp.ContextIdentifier, avp.Mbit, vendor3GPP, datatype.Unsigned32(contextInternet)),
			diam.NewAVP(avp.AllAPNConfigurationsIncludedIndicator, avp.Mbit, vendor3GPP, datatype.Enumerated(allAPNsIncluded)),
			accessPoint(contextInternet, "internet", qciInternet, arpInternet, preemptDisabled, vulnEnabled, internetUplink, internetDownlink),
			accessPoint(contextIMS, "ims", qciIMS, arpIMS, preemptEnabled, vulnDisabled, imsBitrate, imsBitrate),
		},
	})
}

func accessPoint(id uint32, name string, qci, priority, capability, vulnerability int, uplink, downlink uint32) *diam.AVP {
	return diam.NewAVP(avp.APNConfiguration, avp.Mbit, vendor3GPP, &diam.GroupedAVP{
		AVP: []*diam.AVP{
			diam.NewAVP(avp.ContextIdentifier, avp.Mbit, vendor3GPP, datatype.Unsigned32(id)),
			diam.NewAVP(avp.PDNType, avp.Mbit, vendor3GPP, datatype.Enumerated(pdnIPv4)),
			diam.NewAVP(avp.ServiceSelection, avp.Mbit, vendor3GPP, datatype.UTF8String(name)),
			diam.NewAVP(avp.EPSSubscribedQoSProfile, avp.Mbit, vendor3GPP, &diam.GroupedAVP{
				AVP: []*diam.AVP{
					diam.NewAVP(avp.QoSClassIdentifier, avp.Mbit, vendor3GPP, datatype.Enumerated(qci)),
					diam.NewAVP(avp.AllocationRetentionPriority, 0, vendor3GPP, &diam.GroupedAVP{
						AVP: []*diam.AVP{
							diam.NewAVP(avp.PriorityLevel, 0, vendor3GPP, datatype.Unsigned32(priority)),
							diam.NewAVP(avp.PreemptionCapability, 0, vendor3GPP, datatype.Enumerated(capability)),
							diam.NewAVP(avp.PreemptionVulnerability, 0, vendor3GPP, datatype.Enumerated(vulnerability)),
						},
					}),
				},
			}),
			diam.NewAVP(avp.VPLMNDynamicAddressAllowed, avp.Mbit, vendor3GPP, datatype.Enumerated(dynamicAddressAllowed)),
			diam.NewAVP(avp.AMBR, avp.Mbit, vendor3GPP, &diam.GroupedAVP{
				AVP: []*diam.AVP{
					diam.NewAVP(avp.MaxRequestedBandwidthUL, avp.Mbit, vendor3GPP, datatype.Unsigned32(uplink)),
					diam.NewAVP(avp.MaxRequestedBandwidthDL, avp.Mbit, vendor3GPP, datatype.Unsigned32(downlink)),
				},
			}),
		},
	})
}
