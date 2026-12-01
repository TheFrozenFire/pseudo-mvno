package bundle

import (
	"crypto/rand"
	"fmt"

	"github.com/TheFrozenFire/pseudo-mvno/smdp"
)

// Provision installs the eUICC certificate. The certificate's subject serial
// number is this card's EID. A card accepts one certificate.
func (c *EUICC) Provision(id smdp.Identity) error {
	if c == nil {
		return ErrNoCard
	}
	if c.rsp != nil {
		return fmt.Errorf("eUICC already has a certificate")
	}
	serial := ""
	if id.Certificate != nil {
		serial = id.Certificate.Subject.SerialNumber
	}
	if serial != c.eid {
		return fmt.Errorf("certificate EID %q is not %s", serial, c.eid)
	}
	card, err := smdp.NewCard(id)
	if err != nil {
		return err
	}
	c.rsp = card
	return nil
}

// euiccSession is the card side of a download. The platform never sees the
// package key; Load installs it and then discards it.
type euiccSession struct {
	card *EUICC
}

func (s euiccSession) Begin(address string) (smdp.Challenge, error) {
	if s.card.rsp == nil {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return smdp.Challenge{}, err
		}
		return smdp.Challenge{Nonce: nonce[:]}, nil
	}
	return s.card.rsp.Begin(address)
}

func (s euiccSession) AuthenticateServer(auth smdp.ServerAuth, matchingID string) (smdp.ClientAuth, error) {
	if s.card.rsp == nil {
		return smdp.ClientAuth{}, smdp.ErrNoIdentity
	}
	return s.card.rsp.AuthenticateServer(auth, matchingID)
}

func (s euiccSession) Accept(meta smdp.Metadata) (smdp.Prepare, error) {
	if s.card.rsp == nil {
		return smdp.Prepare{}, smdp.ErrNoIdentity
	}
	return s.card.rsp.Accept(meta)
}

func (s euiccSession) Load(pkg smdp.Package) error {
	if s.card.rsp == nil {
		return smdp.ErrNoIdentity
	}
	opened, err := s.card.rsp.Open(pkg)
	if err != nil {
		return err
	}
	defer func() {
		wipe(opened.K)
		wipe(opened.OPc)
	}()
	profile := Profile{
		ICCID:    opened.ICCID,
		IMSI:     opened.IMSI,
		Operator: Operator{MCCMNC: opened.MCCMNC, SPN: opened.SPN, GID1: opened.GID1, GID2: opened.GID2},
		BoundEID: s.card.eid,
		Class:    Class(opened.Class),
		Access:   opened.Access,
	}
	if err := s.card.Install(profile); err != nil {
		return err
	}
	cred := Credential{K: opened.K, OPc: opened.OPc, AcceptedSEQ: opened.SEQ}
	if err := s.card.Personalize(profile.ICCID, cred); err != nil {
		_ = s.card.Delete(profile.ICCID)
		return err
	}
	return nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
