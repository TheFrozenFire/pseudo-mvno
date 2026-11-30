// Package home is the subscriber service a tower registers with.
package home

import "fmt"

// Subscriber is one IMSI the home service can authenticate.
// K and OPc are the subscriber key and the operator variant. The service
// derives each authentication vector from them; it does not store one.
type Subscriber struct {
	IMSI   string
	MSISDN string
	K      []byte
	OPc    []byte
}

func validateSubscriber(sub Subscriber) error {
	if !digits(sub.IMSI, 15) {
		return fmt.Errorf("IMSI %q is not 1 to 15 digits", sub.IMSI)
	}
	if sub.MSISDN == "" {
		return fmt.Errorf("subscriber %s has no MSISDN", sub.IMSI)
	}
	if len(sub.K) != 16 || len(sub.OPc) != 16 {
		return fmt.Errorf("subscriber %s key and OPc are 16 bytes", sub.IMSI)
	}
	return nil
}

func digits(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

type record struct {
	msisdn string
	k      []byte
	opc    []byte
	seq    uint64
}

func newRecord(sub Subscriber) *record {
	return &record{
		msisdn: sub.MSISDN,
		k:      append([]byte(nil), sub.K...),
		opc:    append([]byte(nil), sub.OPc...),
	}
}
