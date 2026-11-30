package bundle

import (
	"errors"
	"fmt"

	"github.com/TheFrozenFire/pseudo-mvno/aka"
)

// ErrWrongCard means the profile was bound to a different eUICC.
var ErrWrongCard = errors.New("profile is bound to a different eUICC")

// ErrUnknownProfile means the ICCID is not installed on this eUICC.
var ErrUnknownProfile = errors.New("profile is not installed")

// Profile is one eSIM profile as the handset software can see it.
// BoundEID is the eUICC the profile was prepared for.
type Profile struct {
	ICCID    string
	IMSI     string
	Operator Operator
	BoundEID string
}

// Credential is the subscriber key provisioned onto one profile.
// AcceptedSEQ is the highest SEQ already stored at index 0. Zero means none have been accepted.
type Credential struct {
	K           []byte
	OPc         []byte
	AcceptedSEQ uint64
}

type profile struct {
	public Profile
	k      []byte
	opc    []byte
	seq    [aka.Indices]uint64
	keyed  bool
}

// EUICC is the handset's eSIM. It stores profiles and enables at most one.
type EUICC struct {
	eid      string
	profiles map[string]*profile
	enabled  string
}

// NewEUICC returns a card with no profiles. eid is the 32-digit eUICC identifier.
func NewEUICC(eid string) (*EUICC, error) {
	if len(eid) != 32 || !digits(eid) {
		return nil, fmt.Errorf("EID %q must be 32 digits", eid)
	}
	return &EUICC{eid: eid, profiles: make(map[string]*profile)}, nil
}

// EID returns this card's identifier.
func (c *EUICC) EID() string { return c.eid }

// Install stores a profile that was bound to this card. The profile is disabled.
func (c *EUICC) Install(p Profile) error {
	if err := validateProfile(p); err != nil {
		return err
	}
	if p.BoundEID != c.eid {
		return ErrWrongCard
	}
	if _, ok := c.profiles[p.ICCID]; ok {
		return fmt.Errorf("profile %s is already installed", p.ICCID)
	}
	p.Operator.GID1 = append([]byte(nil), p.Operator.GID1...)
	p.Operator.GID2 = append([]byte(nil), p.Operator.GID2...)
	c.profiles[p.ICCID] = &profile{public: p}
	return nil
}

// Personalize stores the subscriber key on an installed profile.
func (c *EUICC) Personalize(iccid string, cred Credential) error {
	p, ok := c.profiles[iccid]
	if !ok {
		return ErrUnknownProfile
	}
	if p.keyed {
		return fmt.Errorf("profile %s already holds a key", iccid)
	}
	if len(cred.K) != 16 || len(cred.OPc) != 16 {
		return errors.New("K and OPc are 16 bytes")
	}
	if cred.AcceptedSEQ >= 1<<43 {
		return errors.New("accepted SEQ is out of range")
	}
	p.k = append([]byte(nil), cred.K...)
	p.opc = append([]byte(nil), cred.OPc...)
	if cred.AcceptedSEQ > 0 {
		p.seq[0] = cred.AcceptedSEQ
	}
	p.keyed = true
	return nil
}

// Enable makes iccid the profile the modem presents. Any previously enabled
// profile is disabled.
func (c *EUICC) Enable(iccid string) error {
	if _, ok := c.profiles[iccid]; !ok {
		return ErrUnknownProfile
	}
	c.enabled = iccid
	return nil
}

// Disable turns the profile off. A handset with no enabled profile has no IMSI to present.
func (c *EUICC) Disable(iccid string) error {
	if _, ok := c.profiles[iccid]; !ok {
		return ErrUnknownProfile
	}
	if c.enabled == iccid {
		c.enabled = ""
	}
	return nil
}

// Delete removes an installed profile. Deleting the enabled profile leaves none enabled.
func (c *EUICC) Delete(iccid string) error {
	if _, ok := c.profiles[iccid]; !ok {
		return ErrUnknownProfile
	}
	delete(c.profiles, iccid)
	if c.enabled == iccid {
		c.enabled = ""
	}
	return nil
}

// Enabled returns a copy of the enabled profile.
func (c *EUICC) Enabled() (Profile, bool) {
	if c.enabled == "" {
		return Profile{}, false
	}
	p := c.profiles[c.enabled].public
	p.Operator.GID1 = append([]byte(nil), p.Operator.GID1...)
	p.Operator.GID2 = append([]byte(nil), p.Operator.GID2...)
	return p, true
}

func validateProfile(p Profile) error {
	if len(p.ICCID) < 19 || len(p.ICCID) > 20 || !digits(p.ICCID) {
		return fmt.Errorf("ICCID %q must be 19 or 20 digits", p.ICCID)
	}
	if !digits(p.IMSI) || p.IMSI == "" || len(p.IMSI) > 15 {
		return fmt.Errorf("IMSI %q is not 1 to 15 digits", p.IMSI)
	}
	if err := validateMCCMNC(p.Operator.MCCMNC); err != nil {
		return err
	}
	if len(p.BoundEID) != 32 || !digits(p.BoundEID) {
		return fmt.Errorf("EID %q must be 32 digits", p.BoundEID)
	}
	return nil
}

func digits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
