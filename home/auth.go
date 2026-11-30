package home

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"

	"github.com/TheFrozenFire/pseudo-mvno/aka"
)

var errUnknown = errors.New("unknown subscriber")

func (s *Service) challenge(imsi string, snid, resync []byte) (randB, xres, autn, kasme []byte, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.subs[imsi]
	if !ok {
		return nil, nil, nil, nil, errUnknown
	}
	if len(resync) != 0 {
		if err := rec.resync(resync); err != nil {
			return nil, nil, nil, nil, err
		}
	}
	return rec.vector(snid)
}

func (r *record) vector(snid []byte) (randB, xres, autn, kasme []byte, err error) {
	if r.seq+1 >= 1<<43 {
		return nil, nil, nil, nil, errors.New("sequence number exhausted")
	}
	r.seq++
	sqn, err := aka.EncodeSQN(r.seq, 0)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	randB = make([]byte, 16)
	if _, err := rand.Read(randB); err != nil {
		return nil, nil, nil, nil, err
	}
	out, err := aka.Compute(r.k, r.opc, randB, sqn, aka.EPSAMF)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	autn = make([]byte, 16)
	for i := 0; i < 6; i++ {
		autn[i] = sqn[i] ^ out.AK[i]
	}
	copy(autn[6:8], aka.EPSAMF)
	copy(autn[8:16], out.MACA)
	kasme, err = aka.KASME(out.CK, out.IK, snid, autn[:6])
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return randB, out.RES, autn, kasme, nil
}

func (r *record) resync(info []byte) error {
	if len(info) != 30 {
		return fmt.Errorf("re-synchronisation info is %d bytes", len(info))
	}
	randB, auts := info[:16], info[16:]
	probe, err := aka.Compute(r.k, r.opc, randB, make([]byte, 6), []byte{0, 0})
	if err != nil {
		return err
	}
	sqn := make([]byte, 6)
	for i := range sqn {
		sqn[i] = auts[i] ^ probe.AKStar[i]
	}
	out, err := aka.Compute(r.k, r.opc, randB, sqn, []byte{0, 0})
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(out.MACS, auts[6:]) != 1 {
		return errors.New("re-synchronisation token was rejected")
	}
	seq, _, err := aka.DecodeSQN(sqn)
	if err != nil {
		return err
	}
	r.seq = seq
	return nil
}
