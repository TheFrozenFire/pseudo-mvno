// Package bundle is the handset OS carrier profile and the part of the eUICC
// the handset is allowed to see.
//
// A bundle is the radio profile the OS selected for the enabled SIM. It
// supplies the default access point, the IMS access point and IMS setting,
// the message center, the entitlement server, and the ePDG. It applies only
// when that profile's operator identity matches. It does not provision the
// eUICC and it does not contact the entitlement server. The IMSI the modem
// presents comes from the enabled profile.
//
// Authentication keys stay inside the eUICC. Personalize installs them on a
// profile. Authenticate is the USIM command the modem sends. A profile is
// installed only when it was bound to this card's EID. A download is performed
// by the platform. The LPA authenticates the SM-DP+ certificate and the card's
// EID before the profile is installed. The carrier app does not receive the
// profile package or the keys.
package bundle

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// ErrNoEnabledProfile means the eUICC has no profile enabled.
var ErrNoEnabledProfile = errors.New("eUICC has no enabled profile")

// ErrDoesNotApply means this bundle's operator match rejected the enabled profile.
var ErrDoesNotApply = errors.New("carrier bundle does not apply to the enabled profile")

// ErrNoProvisioning means this bundle has no SM-DP+ address to request a download from.
var ErrNoProvisioning = errors.New("carrier bundle has no SM-DP+ address")

// Operator is the public identity a profile advertises to the handset.
type Operator struct {
	// MCCMNC is the operator PLMN, five or six digits.
	MCCMNC string
	GID1   []byte
	GID2   []byte
	// SPN is the service provider name.
	SPN string
}

// Match is the operator identity this bundle is willing to configure.
// Empty GID1, GID2, SPN, or IMSIPrefix match any value.
type Match struct {
	MCCMNC     string
	GID1       []byte
	GID2       []byte
	SPN        string
	IMSIPrefix string
}

// Settings is what the handset uses when the bundle applies.
// IMSI and ICCID come from the enabled profile. The rest come from the bundle.
type Settings struct {
	ICCID             string
	IMSI              string
	APN               string
	IMSAPN            string
	IMS               string
	MMS               string
	EntitlementServer string
	EPDG              string
}

// ProvisionRequest asks the handset to download a profile for this eUICC.
type ProvisionRequest struct {
	EID        string
	SMDP       string
	MatchingID string
}

// Bundle is one carrier's on-device configuration.
type Bundle struct {
	match             Match
	apn               string
	imsAPN            string
	ims               string
	entitlementServer string
	mms               string
	epdg              string
	smdp              string
	matchingID        string
}

// New builds a bundle. mccmnc, apn, and the entitlement server are required.
// imsAPN and ims are both set when the handset has an IMS access point, and
// both empty when it does not. smdp may be empty when this bundle only
// configures an already installed profile.
func New(match Match, apn, imsAPN, ims, entitlementServer, smdp, matchingID string) (Bundle, error) {
	if err := validateMCCMNC(match.MCCMNC); err != nil {
		return Bundle{}, err
	}
	if apn == "" {
		return Bundle{}, errors.New("APN is required")
	}
	if (imsAPN == "") != (ims == "") {
		return Bundle{}, errors.New("IMS access point requires the IMS setting")
	}
	if imsAPN != "" && imsAPN == apn {
		return Bundle{}, errors.New("IMS access point and the default access point are different")
	}
	if entitlementServer == "" {
		return Bundle{}, errors.New("entitlement server is required")
	}
	return Bundle{
		match: Match{
			MCCMNC:     match.MCCMNC,
			GID1:       append([]byte(nil), match.GID1...),
			GID2:       append([]byte(nil), match.GID2...),
			SPN:        match.SPN,
			IMSIPrefix: match.IMSIPrefix,
		},
		apn:               apn,
		imsAPN:            imsAPN,
		ims:               ims,
		entitlementServer: entitlementServer,
		smdp:              smdp,
		matchingID:        matchingID,
	}, nil
}

// WithRadio records the message center and the ePDG. Both are handset
// settings. Neither is an eUICC command.
func (b Bundle) WithRadio(mms, epdg string) Bundle {
	b.mms = mms
	b.epdg = epdg
	return b
}

// Settings reads the enabled profile and returns the handset configuration
// when this bundle applies to it.
func (b Bundle) Settings(card *EUICC) (Settings, error) {
	if card == nil {
		return Settings{}, errors.New("eUICC is required")
	}
	profile, ok := card.Enabled()
	if !ok {
		return Settings{}, ErrNoEnabledProfile
	}
	if !applies(b.match, profile) {
		return Settings{}, ErrDoesNotApply
	}
	return Settings{
		ICCID:             profile.ICCID,
		IMSI:              profile.IMSI,
		APN:               b.apn,
		IMSAPN:            b.imsAPN,
		IMS:               b.ims,
		MMS:               b.mms,
		EntitlementServer: b.entitlementServer,
		EPDG:              b.epdg,
	}, nil
}

// RequestProvision names the SM-DP+ download for this card.
func (b Bundle) RequestProvision(card *EUICC) (ProvisionRequest, error) {
	if card == nil {
		return ProvisionRequest{}, errors.New("eUICC is required")
	}
	if b.smdp == "" {
		return ProvisionRequest{}, ErrNoProvisioning
	}
	return ProvisionRequest{EID: card.EID(), SMDP: b.smdp, MatchingID: b.matchingID}, nil
}

func applies(match Match, profile Profile) bool {
	op := profile.Operator
	if match.MCCMNC != op.MCCMNC {
		return false
	}
	if match.SPN != "" && match.SPN != op.SPN {
		return false
	}
	if match.GID1 != nil && !bytes.Equal(match.GID1, op.GID1) {
		return false
	}
	if match.GID2 != nil && !bytes.Equal(match.GID2, op.GID2) {
		return false
	}
	if match.IMSIPrefix != "" && !strings.HasPrefix(profile.IMSI, match.IMSIPrefix) {
		return false
	}
	return true
}

func validateMCCMNC(s string) error {
	if len(s) != 5 && len(s) != 6 {
		return fmt.Errorf("MCC-MNC %q must be 5 or 6 digits", s)
	}
	if !digits(s) {
		return fmt.Errorf("MCC-MNC %q must be 5 or 6 digits", s)
	}
	return nil
}
