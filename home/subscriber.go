// Package home is the subscriber service a tower registers with.
package home

import "fmt"

// Vector is the authentication material the home service returns for one subscriber.
type Vector struct {
	RAND  []byte
	XRES  []byte
	AUTN  []byte
	KASME []byte
}

// Subscriber is one IMSI the home service can authenticate.
type Subscriber struct {
	IMSI   string
	MSISDN string
	Vector Vector
}

func validateSubscriber(sub Subscriber) error {
	if !digits(sub.IMSI, 15) {
		return fmt.Errorf("IMSI %q is not 1 to 15 digits", sub.IMSI)
	}
	if sub.MSISDN == "" {
		return fmt.Errorf("subscriber %s has no MSISDN", sub.IMSI)
	}
	if len(sub.Vector.RAND) != 16 || len(sub.Vector.XRES) != 8 || len(sub.Vector.AUTN) != 16 || len(sub.Vector.KASME) != 32 {
		return fmt.Errorf("subscriber %s vector must be RAND 16, XRES 8, AUTN 16, KASME 32 bytes", sub.IMSI)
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

func copySubscriber(sub Subscriber) Subscriber {
	sub.Vector = Vector{
		RAND:  append([]byte(nil), sub.Vector.RAND...),
		XRES:  append([]byte(nil), sub.Vector.XRES...),
		AUTN:  append([]byte(nil), sub.Vector.AUTN...),
		KASME: append([]byte(nil), sub.Vector.KASME...),
	}
	return sub
}
