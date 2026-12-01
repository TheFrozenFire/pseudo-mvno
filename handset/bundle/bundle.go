// Package bundle is the carrier software on a handset and the part of the
// eUICC that software is allowed to see.
//
// A bundle carries the handset settings for one operator: the default access
// point, the IMS access point and IMS setting, and the entitlement server.
// It applies only to the profile the eUICC currently has enabled, and only
// when that profile's operator identity matches. The IMSI comes from the
// enabled profile. The settings come from the bundle.
//
// Authentication keys stay inside the eUICC. Personalize installs them on a
// profile. Authenticate is the USIM command the handset sends; the key is
// not returned. A profile is installed only when it was bound to this card's EID.
// Download is a request that names the SM-DP+ and this card. The bundle
// does not receive the profile contents.
package bundle

import (
	"bytes"
	"errors"
	"fmt"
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
// Empty GID1, GID2, or SPN match any value.
type Match struct {
	MCCMNC string
	GID1   []byte
	GID2   []byte
	SPN    string
}

// Settings is what the handset uses when the bundle applies.
// IMSI and ICCID come from the enabled profile. The rest come from the bundle.
type Settings struct {
	ICCID             string
	IMSI              string
	APN               string
	IMSAPN            string
	IMS               string
	EntitlementServer string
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
			MCCMNC: match.MCCMNC,
			GID1:   append([]byte(nil), match.GID1...),
			GID2:   append([]byte(nil), match.GID2...),
			SPN:    match.SPN,
		},
		apn:               apn,
		imsAPN:            imsAPN,
		ims:               ims,
		entitlementServer: entitlementServer,
		smdp:              smdp,
		matchingID:        matchingID,
	}, nil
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
	if !applies(b.match, profile.Operator) {
		return Settings{}, ErrDoesNotApply
	}
	return Settings{
		ICCID:             profile.ICCID,
		IMSI:              profile.IMSI,
		APN:               b.apn,
		IMSAPN:            b.imsAPN,
		IMS:               b.ims,
		EntitlementServer: b.entitlementServer,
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

func applies(match Match, op Operator) bool {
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
