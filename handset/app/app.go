// Package app is the carrier application on the handset.
//
// The app asks the platform to download and delete profiles. It does not
// receive the profile package or the subscriber key. It decides that a
// download succeeded only from the platform inventory and from carrier
// privilege. Privilege is the enabled profile's access rules, not the
// MCC-MNC.
//
// The IMSI the app reads comes from an applet on a logical channel. The
// modem's IMSI and its AUTHENTICATE command are a different path.
//
// Once the profile grants privilege, the platform asks the app for a
// carrier configuration. That configuration is not the radio profile the
// modem uses to attach.
package app

import (
	"errors"

	"github.com/TheFrozenFire/pseudo-mvno/handset/bundle"
)

// ErrNotConfirmed means the app did not treat the download as successful.
var ErrNotConfirmed = errors.New("download was not confirmed")

// ErrNoPrivilege means the enabled profile does not list this app.
var ErrNoPrivilege = errors.New("carrier privilege is not held")

// ErrStatus means the applet response was not status 9000.
var ErrStatus = errors.New("applet status is not 9000")

// Strategy chooses the carrier configuration the app publishes.
type Strategy int

const (
	// StrategyDefault names the carrier and leaves VoLTE available.
	StrategyDefault Strategy = iota
	// StrategyIMSOff forces the IMS-related services off and leaves tethering on.
	StrategyIMSOff
)

// Config is the carrier configuration the platform requests from a privileged app.
type Config struct {
	Name        string
	VoLTE       bool
	WiFiCalling bool
	Video       bool
	RCS         bool
	MMS         bool
	DataRoaming bool
	Tethering   bool
}

// Installation is a download the app accepted. It names the ICCID only.
type Installation struct {
	ICCID   string
	Enabled bool
}

// Card is the eUICC surface the app uses to read an applet.
type Card interface {
	OpenLogicalChannel(aid []byte) (int, error)
	CloseLogicalChannel(channel int) error
	Transmit(channel int, cla, ins, p1, p2 byte, le int) ([]byte, uint16, error)
}

// LPA is the platform the app asks to download, delete, and inventory.
type LPA interface {
	Download(code bundle.ActivationCode, switchAfter bool) (bundle.Outcome, error)
	Delete(iccid string) error
	HasPrivilege() bool
	CanManage(iccid string) bool
	Subscriptions() []bundle.Subscription
}

// App is one carrier application.
type App struct {
	name     string
	strategy Strategy
	lpa      LPA
	card     Card
	recorded map[string]bool
}

// New returns a carrier app. name is the carrier name it publishes.
func New(name string, strategy Strategy, lpa LPA, card Card) (*App, error) {
	if name == "" {
		return nil, errors.New("carrier name is required")
	}
	if lpa == nil {
		return nil, errors.New("platform is required")
	}
	if card == nil {
		return nil, errors.New("eUICC is required")
	}
	return &App{
		name:     name,
		strategy: strategy,
		lpa:      lpa,
		card:     card,
		recorded: map[string]bool{},
	}, nil
}

// Download asks the platform to install the profile named by an activation
// code. switchAfter enables it. target is the ICCID the app already expects,
// empty on a first download. repeat is a download of a profile the app has
// requested before.
//
// A blank SM-DP+ address or matching ID never reaches the platform. A timeout
// is not recorded, even when the card finishes the install. Success is
// recorded only when the app holds carrier privilege and either the target
// ICCID is installed or, on a first download with no target, privilege is
// present. A repeat whose target ICCID is absent is not success.
func (a *App) Download(activation string, switchAfter bool, target string, repeat bool) (Installation, error) {
	code, err := bundle.ParseActivationCode(activation)
	if err != nil {
		return Installation{}, err
	}
	out, err := a.lpa.Download(code, switchAfter)
	if err != nil {
		return Installation{}, err
	}
	if out.Ambiguous {
		return a.confirm(target, repeat)
	}
	if out.ICCID == "" {
		return Installation{}, ErrNotConfirmed
	}
	return a.confirm(out.ICCID, false)
}

// Delete asks the platform to remove a subscription this app can manage.
func (a *App) Delete(iccid string) error {
	if !a.lpa.CanManage(iccid) {
		return bundle.ErrCannotManage
	}
	if err := a.lpa.Delete(iccid); err != nil {
		return err
	}
	delete(a.recorded, iccid)
	return nil
}

// Recorded reports whether the app treated that ICCID as a successful download.
func (a *App) Recorded(iccid string) bool {
	return a != nil && a.recorded[iccid]
}

// ReadIMSI reads the enabled profile's IMSI file with the applet for class.
// The response is kept only when the status word is 9000. The channel is
// closed on every path that opened one. Opening the channel is tried three
// times. A status word other than 9000 is not tried again.
func (a *App) ReadIMSI(class bundle.Class) ([]byte, error) {
	cmd, err := bundle.AppletFor(class)
	if err != nil {
		return nil, err
	}
	var last error
	for range 3 {
		body, err := a.exchange(cmd)
		if err == nil {
			return append([]byte(nil), body...), nil
		}
		if errors.Is(err, ErrStatus) {
			return nil, err
		}
		last = err
	}
	return nil, last
}

// CarrierConfig is the bundle the platform asks for once privilege is held.
// mcc and mnc are read from the subscription and do not change the result.
func (a *App) CarrierConfig(mcc, mnc string) (Config, error) {
	if !a.lpa.HasPrivilege() {
		return Config{}, ErrNoPrivilege
	}
	cfg := Config{Name: a.name, Tethering: true}
	switch a.strategy {
	case StrategyIMSOff:
		return cfg, nil
	default:
		cfg.VoLTE = true
		cfg.MMS = true
		return cfg, nil
	}
}

func (a *App) confirm(target string, repeat bool) (Installation, error) {
	if !a.lpa.HasPrivilege() {
		return Installation{}, ErrNotConfirmed
	}
	subs := a.lpa.Subscriptions()
	if target != "" {
		for _, sub := range subs {
			if sub.ICCID != target {
				continue
			}
			a.recorded[sub.ICCID] = true
			return Installation{ICCID: sub.ICCID, Enabled: sub.Enabled}, nil
		}
		return Installation{}, ErrNotConfirmed
	}
	if repeat {
		return Installation{}, ErrNotConfirmed
	}
	for _, sub := range subs {
		if !sub.Enabled {
			continue
		}
		a.recorded[sub.ICCID] = true
		return Installation{ICCID: sub.ICCID, Enabled: true}, nil
	}
	return Installation{}, ErrNotConfirmed
}

func (a *App) exchange(cmd bundle.Applet) ([]byte, error) {
	ch, err := a.card.OpenLogicalChannel(cmd.AID)
	if err != nil {
		return nil, err
	}
	defer a.card.CloseLogicalChannel(ch)
	body, sw, err := a.card.Transmit(ch, 0x80, cmd.INS, cmd.P1, cmd.P2, cmd.Le)
	if err != nil {
		return nil, err
	}
	if sw != 0x9000 {
		return nil, ErrStatus
	}
	return body, nil
}
