package bundle

import (
	"bytes"
	"strings"
)

// Selector is one way a platform matches an enabled profile to a radio profile.
// A nil GID1, an empty SPN, or an empty IMSIPrefix is not part of the match.
type Selector struct {
	MCCMNC     string
	GID1       []byte
	SPN        string
	IMSIPrefix string
}

// Radio is one OS carrier profile: the settings applied after a profile is
// enabled. It does not provision the eUICC.
type Radio struct {
	Selectors         []Selector
	APN               string
	IMSAPN            string
	IMS               string
	MMS               string
	EntitlementServer string
	EPDG              string
}

// Catalog is one platform's list of radio profiles. Another platform holds
// a different list.
type Catalog struct {
	radios []Radio
}

// NewCatalog copies radios into a platform list.
func NewCatalog(radios ...Radio) Catalog {
	out := make([]Radio, len(radios))
	for i, radio := range radios {
		out[i] = copyRadio(radio)
	}
	return Catalog{radios: out}
}

// Select returns the first radio profile whose selectors match p.
func (c Catalog) Select(p Profile) (Radio, error) {
	for _, radio := range c.radios {
		if radio.matches(p) {
			return copyRadio(radio), nil
		}
	}
	return Radio{}, ErrDoesNotApply
}

// Bundle is the handset bundle for this radio profile, checked against match.
// The bundle does not name an SM-DP+.
func (r Radio) Bundle(match Match) (Bundle, error) {
	b, err := New(match, r.APN, r.IMSAPN, r.IMS, r.EntitlementServer, "", "")
	if err != nil {
		return Bundle{}, err
	}
	return b.WithRadio(r.MMS, r.EPDG), nil
}

func (r Radio) matches(p Profile) bool {
	for _, sel := range r.Selectors {
		if sel.matches(p) {
			return true
		}
	}
	return false
}

func (s Selector) matches(p Profile) bool {
	if s.MCCMNC == "" || s.MCCMNC != p.Operator.MCCMNC {
		return false
	}
	if s.GID1 != nil && !bytes.Equal(s.GID1, p.Operator.GID1) {
		return false
	}
	if s.SPN != "" && s.SPN != p.Operator.SPN {
		return false
	}
	if s.IMSIPrefix != "" && !strings.HasPrefix(p.IMSI, s.IMSIPrefix) {
		return false
	}
	return true
}

func copyRadio(r Radio) Radio {
	selectors := make([]Selector, len(r.Selectors))
	for i, sel := range r.Selectors {
		sel.GID1 = append([]byte(nil), sel.GID1...)
		selectors[i] = sel
	}
	r.Selectors = selectors
	return r
}
