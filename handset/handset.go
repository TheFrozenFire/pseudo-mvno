// Package handset is a subscriber identity that asks a tower to attach.
package handset

import (
	"context"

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
