package bundle

import (
	"context"
	"crypto/subtle"
	"errors"
	"net"
	"strings"

	"github.com/TheFrozenFire/pseudo-mvno/smdp"
)

var (
	// ErrNoCard means the handset has no eUICC to download onto.
	ErrNoCard = errors.New("no eUICC")

	// ErrCardOff means the eUICC is present and switched off.
	ErrCardOff = errors.New("eUICC is off")

	// ErrActiveProfile means a profile is still enabled.
	ErrActiveProfile = errors.New("an enabled profile must be deactivated before a download")

	// ErrActivationCode means the activation code has a blank SM-DP+ address or matching ID.
	ErrActivationCode = errors.New("activation code is incomplete")

	// ErrInvalidMatchingID means the SM-DP+ rejected the matching ID.
	ErrInvalidMatchingID = smdp.ErrInvalidMatchingID

	// ErrEIDMismatch means the SM-DP+ refused this card's EID.
	ErrEIDMismatch = smdp.ErrEIDMismatch

	// ErrNoProfile means the SM-DP+ has no profile for this request.
	ErrNoProfile = smdp.ErrNoProfile

	// ErrTimeout means the caller stopped waiting. The card may already hold the profile.
	ErrTimeout = errors.New("download timed out")

	// ErrCannotManage means this app cannot delete that subscription.
	ErrCannotManage = errors.New("subscription cannot be managed")
)

// ActivationCode is the LPA string LPA:1$<SM-DP+>$<matching ID>.
type ActivationCode struct {
	SMDP       string
	MatchingID string
}

// ParseActivationCode splits an LPA activation code. A blank SM-DP+ address
// or a blank matching ID is refused.
func ParseActivationCode(s string) (ActivationCode, error) {
	parts := strings.Split(s, "$")
	if len(parts) != 3 || parts[0] != "LPA:1" || parts[1] == "" || parts[2] == "" {
		return ActivationCode{}, ErrActivationCode
	}
	return ActivationCode{SMDP: parts[1], MatchingID: parts[2]}, nil
}

func (c ActivationCode) String() string {
	return "LPA:1$" + c.SMDP + "$" + c.MatchingID
}

// Outcome is what the platform tells the carrier app. It names an ICCID or
// says the result was ambiguous. It does not carry a profile package or a key.
type Outcome struct {
	Ambiguous bool
	ICCID     string
	Enabled   bool
}

// Subscription is one installed profile as the platform inventory reports it.
type Subscription struct {
	ICCID   string
	Class   Class
	Enabled bool
}

// Platform is the handset LPA. It talks to an SM-DP+ and writes the eUICC.
// The carrier app calls it and sees only the outcome.
type Platform struct {
	card      *EUICC
	cert      []byte
	dial      func(address string) (net.Conn, func() error, error)
	ctx       context.Context
	off       bool
	slow      bool
	ambiguous bool
}

// NewPlatform returns an LPA for card. cert is the carrier app's certificate
// hash. Privilege is whether an enabled profile's access rules contain it.
func NewPlatform(card *EUICC, cert []byte) *Platform {
	return &Platform{
		card: card,
		cert: append([]byte(nil), cert...),
	}
}

// SetDial tells the platform how to reach an SM-DP+. The function returns the
// connection and a wait for the peer's result. The platform speaks only the
// client side of that connection.
func (p *Platform) SetDial(dial func(address string) (net.Conn, func() error, error)) {
	if p == nil {
		return
	}
	p.dial = dial
}

// SetContext aborts a download when ctx is cancelled.
func (p *Platform) SetContext(ctx context.Context) {
	if p == nil {
		return
	}
	p.ctx = ctx
}

// SetOff marks the eUICC powered down. A nil card is a missing eUICC, which
// is a different failure.
func (p *Platform) SetOff(off bool) {
	if p == nil {
		return
	}
	p.off = off
}

// SetSlow makes Download install the profile and then report a timeout.
func (p *Platform) SetSlow(slow bool) {
	if p == nil {
		return
	}
	p.slow = slow
}

// SetAmbiguous makes a completed download report no ICCID.
func (p *Platform) SetAmbiguous(ambiguous bool) {
	if p == nil {
		return
	}
	p.ambiguous = ambiguous
}

// Download asks the SM-DP+ named by code to authenticate this card and release
// a profile. switchAfter enables the new profile. An enabled profile must
// already have been deactivated. Keys are stored on the card and are not part
// of the outcome.
func (p *Platform) Download(code ActivationCode, switchAfter bool) (Outcome, error) {
	if p == nil || p.card == nil {
		return Outcome{}, ErrNoCard
	}
	if p.off {
		return Outcome{}, ErrCardOff
	}
	if code.SMDP == "" || code.MatchingID == "" {
		return Outcome{}, ErrActivationCode
	}
	if p.card.enabled != "" {
		return Outcome{}, ErrActiveProfile
	}
	if p.dial == nil {
		return Outcome{}, ErrNoProfile
	}
	if err := contextErr(p.ctx); err != nil {
		return Outcome{}, err
	}
	conn, finish, err := p.dial(code.SMDP)
	if err != nil {
		return Outcome{}, err
	}
	stop := make(chan struct{})
	if p.ctx != nil {
		go func() {
			select {
			case <-p.ctx.Done():
				_ = conn.Close()
			case <-stop:
			}
		}()
	}
	meta, err := smdp.Exchange(conn, euiccSession{card: p.card}, code.SMDP, code.MatchingID)
	close(stop)
	var peer error
	if finish != nil {
		peer = finish()
	}
	if cancelled := contextErr(p.ctx); cancelled != nil {
		return Outcome{}, cancelled
	}
	if err != nil {
		return Outcome{}, err
	}
	if peer != nil {
		return Outcome{}, peer
	}
	enabled := false
	if switchAfter {
		if err := p.card.Enable(meta.ICCID); err != nil {
			return Outcome{}, err
		}
		enabled = true
	}
	if p.slow {
		return Outcome{}, ErrTimeout
	}
	if p.ambiguous {
		return Outcome{Ambiguous: true}, nil
	}
	return Outcome{ICCID: meta.ICCID, Enabled: enabled}, nil
}

// Delete removes a subscription the app is allowed to manage.
func (p *Platform) Delete(iccid string) error {
	if p == nil || p.card == nil {
		return ErrNoCard
	}
	if !p.CanManage(iccid) {
		return ErrCannotManage
	}
	return p.card.Delete(iccid)
}

// HasPrivilege reports whether the enabled profile lists this app's certificate.
func (p *Platform) HasPrivilege() bool {
	if p == nil || p.card == nil {
		return false
	}
	profile, ok := p.card.Enabled()
	if !ok {
		return false
	}
	return allows(profile.Access, p.cert)
}

// CanManage reports whether that profile lists this app's certificate.
func (p *Platform) CanManage(iccid string) bool {
	if p == nil || p.card == nil {
		return false
	}
	profile, ok := p.card.Profile(iccid)
	if !ok {
		return false
	}
	return allows(profile.Access, p.cert)
}

// Subscriptions is the platform inventory. It does not include keys.
func (p *Platform) Subscriptions() []Subscription {
	if p == nil || p.card == nil {
		return nil
	}
	out := make([]Subscription, 0, len(p.card.ICCIDs()))
	for _, iccid := range p.card.ICCIDs() {
		profile, ok := p.card.Profile(iccid)
		if !ok {
			continue
		}
		_, enabled := p.card.Enabled()
		out = append(out, Subscription{
			ICCID:   profile.ICCID,
			Class:   profile.Class,
			Enabled: enabled && profile.ICCID == iccid,
		})
	}
	return out
}

func contextErr(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return context.Cause(ctx)
}

func allows(access [][]byte, cert []byte) bool {
	if len(cert) == 0 {
		return false
	}
	for _, hash := range access {
		if len(hash) == len(cert) && subtle.ConstantTimeCompare(hash, cert) == 1 {
			return true
		}
	}
	return false
}
