// Package nas is the NAS the handset exchanges with the tower.
//
// Authentication messages are plain EPS mobility management from 3GPP TS 24.301.
// The security header is the plain-NAS header: the tower has no NAS security
// context yet. PDN connectivity messages are plain EPS session management.
package nas

import (
	"errors"
	"fmt"
)

const (
	// CauseMACFailure is EMM cause 20.
	CauseMACFailure = 0x14
	// CauseSynchFailure is EMM cause 21.
	CauseSynchFailure = 0x15
	// CauseNonEPSAuthenticationUnacceptable is EMM cause 26.
	// The handset sends it when the AMF separation bit is clear.
	CauseNonEPSAuthenticationUnacceptable = 0x1a

	authRequest  = 0x52
	authResponse = 0x53
	authFailure  = 0x5c
	failureParam = 0x30
	plainEMM     = 0x07
)

// UE is the mobile that answers a NAS message.
type UE interface {
	IMSI() (string, error)
	NAS(pdu []byte) ([]byte, error)
}

// AuthenticationRequest builds an authentication request. ksi is the native key set identifier, 0 to 6.
func AuthenticationRequest(ksi byte, rand, autn []byte) ([]byte, error) {
	if ksi > 6 {
		return nil, fmt.Errorf("KSI %d", ksi)
	}
	if len(rand) != 16 || len(autn) != 16 {
		return nil, errors.New("RAND and AUTN are 16 bytes")
	}
	pdu := make([]byte, 0, 36)
	pdu = append(pdu, plainEMM, authRequest, ksi)
	pdu = append(pdu, rand...)
	pdu = append(pdu, byte(len(autn)))
	pdu = append(pdu, autn...)
	return pdu, nil
}

// ParseAuthenticationRequest reads an authentication request.
func ParseAuthenticationRequest(pdu []byte) (ksi byte, rand, autn []byte, err error) {
	if len(pdu) != 36 || pdu[0] != plainEMM || pdu[1] != authRequest {
		return 0, nil, nil, errors.New("not an authentication request")
	}
	if pdu[2] > 6 {
		return 0, nil, nil, fmt.Errorf("KSI %d", pdu[2])
	}
	if pdu[19] != 16 {
		return 0, nil, nil, fmt.Errorf("AUTN length %d", pdu[19])
	}
	return pdu[2], append([]byte(nil), pdu[3:19]...), append([]byte(nil), pdu[20:36]...), nil
}

// AuthenticationResponse builds an authentication response carrying RES.
func AuthenticationResponse(res []byte) ([]byte, error) {
	if len(res) < 4 || len(res) > 16 {
		return nil, fmt.Errorf("RES is %d bytes", len(res))
	}
	pdu := make([]byte, 0, 3+len(res))
	pdu = append(pdu, plainEMM, authResponse, byte(len(res)))
	pdu = append(pdu, res...)
	return pdu, nil
}

// ParseAuthenticationResponse reads RES from an authentication response.
func ParseAuthenticationResponse(pdu []byte) ([]byte, error) {
	if len(pdu) < 4 || pdu[0] != plainEMM || pdu[1] != authResponse {
		return nil, errors.New("not an authentication response")
	}
	n := int(pdu[2])
	if n < 4 || n > 16 || len(pdu) != 3+n {
		return nil, fmt.Errorf("RES length %d", n)
	}
	return append([]byte(nil), pdu[3:]...), nil
}

// AuthenticationFailure builds an authentication failure.
// auts is present only for a synchronisation failure, and then it is 14 bytes.
func AuthenticationFailure(cause byte, auts []byte) ([]byte, error) {
	switch cause {
	case CauseMACFailure, CauseNonEPSAuthenticationUnacceptable:
		if len(auts) != 0 {
			return nil, errors.New("authentication failure parameter is only sent for a synchronisation failure")
		}
		return []byte{plainEMM, authFailure, cause}, nil
	case CauseSynchFailure:
		if len(auts) != 14 {
			return nil, fmt.Errorf("AUTS is %d bytes", len(auts))
		}
		pdu := make([]byte, 0, 19)
		pdu = append(pdu, plainEMM, authFailure, cause, failureParam, byte(len(auts)))
		pdu = append(pdu, auts...)
		return pdu, nil
	default:
		return nil, fmt.Errorf("EMM cause %d", cause)
	}
}

// ParseAuthenticationFailure reads an authentication failure.
// auts is nil unless the cause is a synchronisation failure.
func ParseAuthenticationFailure(pdu []byte) (cause byte, auts []byte, err error) {
	if len(pdu) < 3 || pdu[0] != plainEMM || pdu[1] != authFailure {
		return 0, nil, errors.New("not an authentication failure")
	}
	cause = pdu[2]
	switch cause {
	case CauseMACFailure, CauseNonEPSAuthenticationUnacceptable:
		if len(pdu) != 3 {
			return 0, nil, errors.New("authentication failure has extra bytes")
		}
		return cause, nil, nil
	case CauseSynchFailure:
		if len(pdu) != 19 || pdu[3] != failureParam || pdu[4] != 14 {
			return 0, nil, errors.New("synchronisation failure has no AUTS")
		}
		return cause, append([]byte(nil), pdu[5:]...), nil
	default:
		return 0, nil, fmt.Errorf("EMM cause %d", cause)
	}
}
