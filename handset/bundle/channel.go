package bundle

import (
	"bytes"
	"errors"
	"fmt"
)

// Class is a property of an installed profile. It selects the applet the
// carrier app reads the IMSI from. Three classes share one applet. The
// fourth uses the other. Any other value has no reader.
type Class string

const (
	ClassShared  Class = "shared"
	ClassSharedB Class = "shared-b"
	ClassSharedC Class = "shared-c"
	ClassDirect  Class = "direct"
)

// Applet is one carrier-app command. Le 0 means 256, the ISO 7816 short
// length. The command data field is empty. CLA is 0x80 on the wire.
type Applet struct {
	AID []byte
	INS byte
	P1  byte
	P2  byte
	Le  int
}

var (
	aidShared = []byte{0xA0, 0x00, 0x00, 0x00, 0x22, 0x73, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}
	aidDirect = []byte{0xF0, 0x00, 0x00, 0x50, 0x54, 0x00, 0x00}
)

// ErrNoApplet means the enabled profile has no selectable applet for that AID.
var ErrNoApplet = errors.New("applet is not selectable")

// ErrNoChannel means the logical channel is not open.
var ErrNoChannel = errors.New("logical channel is not open")

// AppletFor returns the command for a profile class.
func AppletFor(class Class) (Applet, error) {
	switch class {
	case ClassShared, ClassSharedB, ClassSharedC:
		return Applet{AID: append([]byte(nil), aidShared...), INS: 0x01, P1: 0x6F, P2: 0x07, Le: 0}, nil
	case ClassDirect:
		return Applet{AID: append([]byte(nil), aidDirect...), INS: 0x20, P1: 0x00, P2: 0x00, Le: 9}, nil
	default:
		return Applet{}, fmt.Errorf("profile class %q has no IMSI reader", class)
	}
}

// IMSIFile is the 9-byte EF_IMSI body for imsi, as TS 31.102 stores it.
func IMSIFile(imsi string) ([]byte, error) {
	n := len(imsi)
	if n < 1 || n > 15 || !digits(imsi) {
		return nil, fmt.Errorf("IMSI %q is not 1 to 15 digits", imsi)
	}
	out := bytes.Repeat([]byte{0xFF}, 9)
	out[0] = byte(1 + n/2)
	odd := byte(0)
	if n%2 == 1 {
		odd = 1
	}
	out[1] = (imsi[0]-'0')<<4 | odd<<3 | 0x01
	idx := 2
	for i := 1; i < n; i += 2 {
		lo := imsi[i] - '0'
		hi := byte(0x0F)
		if i+1 < n {
			hi = imsi[i+1] - '0'
		}
		out[idx] = hi<<4 | lo
		idx++
	}
	return out, nil
}

// HoldChannels makes OpenLogicalChannel fail. AUTHENTICATE does not use a
// logical channel and is unaffected.
func (c *EUICC) HoldChannels(hold bool) {
	if c == nil {
		return
	}
	c.holdChannels = hold
}

// OpenLogicalChannel selects an applet on the enabled profile. The channel
// number is from 1 to 8. The basic channel is not issued.
func (c *EUICC) OpenLogicalChannel(aid []byte) (int, error) {
	if c == nil {
		return 0, ErrNoCard
	}
	if c.holdChannels {
		return 0, ErrNoChannel
	}
	want, ok := c.enabledApplet()
	if !ok || !bytes.Equal(want.AID, aid) {
		return 0, ErrNoApplet
	}
	if c.channels == nil {
		c.channels = map[int]Applet{}
	}
	for id := 1; id <= 8; id++ {
		if _, open := c.channels[id]; open {
			continue
		}
		c.channels[id] = want
		return id, nil
	}
	return 0, ErrNoChannel
}

// CloseLogicalChannel releases a channel opened on this card.
func (c *EUICC) CloseLogicalChannel(channel int) error {
	if c == nil {
		return ErrNoCard
	}
	if c.channels == nil {
		return ErrNoChannel
	}
	if _, ok := c.channels[channel]; !ok {
		return ErrNoChannel
	}
	delete(c.channels, channel)
	return nil
}

// Transmit sends one command on an open logical channel. A status word other
// than 9000 is returned with the body, not as an error. Le 0 means 256.
func (c *EUICC) Transmit(channel int, cla, ins, p1, p2 byte, le int) ([]byte, uint16, error) {
	if c == nil {
		return nil, 0, ErrNoCard
	}
	applet, ok := c.channels[channel]
	if !ok {
		return nil, 0, ErrNoChannel
	}
	if cla != 0x80 {
		return nil, 0x6E00, nil
	}
	if ins != applet.INS {
		return nil, 0x6D00, nil
	}
	if p1 != applet.P1 || p2 != applet.P2 {
		return nil, 0x6A86, nil
	}
	if le != applet.Le {
		return nil, 0x6700, nil
	}
	profile, ok := c.Enabled()
	if !ok {
		return nil, 0x6985, nil
	}
	body, err := IMSIFile(profile.IMSI)
	if err != nil {
		return nil, 0, err
	}
	return body, 0x9000, nil
}

func (c *EUICC) enabledApplet() (Applet, bool) {
	profile, ok := c.Enabled()
	if !ok {
		return Applet{}, false
	}
	applet, err := AppletFor(profile.Class)
	if err != nil {
		return Applet{}, false
	}
	return applet, true
}
