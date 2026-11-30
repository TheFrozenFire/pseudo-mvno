// Package handset is a subscriber identity that asks a tower to attach.
package handset

import (
	"context"
	"net"

	"github.com/TheFrozenFire/pseudo-mvno/tower"
)

// Handset is the IMSI a subscriber presents to a tower. It does not speak Diameter.
type Handset struct {
	IMSI string
}

// Attach asks the tower to register this handset with its home service.
func (h Handset) Attach(ctx context.Context, tw *tower.Tower) (tower.Result, error) {
	return tw.Attach(ctx, h.IMSI)
}

// Send asks the tower to carry payload to dst on the open user-plane session.
func (h Handset) Send(ctx context.Context, tw *tower.Tower, dst net.IP, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return tw.SendUser(h.IMSI, dst, payload)
}

// Receive returns the next payload the gateway sent to this handset.
func (h Handset) Receive(ctx context.Context, tw *tower.Tower) ([]byte, error) {
	return tw.ReceiveUser(ctx, h.IMSI)
}
