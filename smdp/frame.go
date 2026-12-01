package smdp

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
)

const maxMessage = 1 << 20

const (
	kindInitiate   = "initiate"
	kindServerAuth = "serverAuth"
	kindClientAuth = "clientAuth"
	kindMetadata   = "metadata"
	kindPrepare    = "prepare"
	kindPackage    = "package"
	kindNotify     = "notify"
	kindError      = "error"
)

type envelope struct {
	Kind string
	Body json.RawMessage
}

type initiateDTO struct {
	Address   string
	Challenge []byte
}

type serverAuthDTO struct {
	TransactionID   []byte
	EUICCChallenge  []byte
	ServerChallenge []byte
	Address         string
	Certificate     []byte
	Signature       []byte
}

type clientAuthDTO struct {
	TransactionID   []byte
	ServerChallenge []byte
	Address         string
	MatchingID      string
	EID             string
	Certificate     []byte
	Chain           [][]byte
	Signature       []byte
}

type metadataDTO struct {
	TransactionID []byte
	ICCID         string
	SPN           string
	Certificate   []byte
	Signature     []byte
}

type prepareDTO struct {
	TransactionID []byte
	ICCID         string
	Signature     []byte
}

type packageDTO struct {
	TransactionID []byte
	Box           []byte
	Certificate   []byte
	Signature     []byte
}

type notifyDTO struct {
	TransactionID []byte
	ICCID         string
}

type errorDTO struct {
	Code string
}

type plainProfile struct {
	ICCID  string   `json:"iccid"`
	IMSI   string   `json:"imsi"`
	MCCMNC string   `json:"mccmnc"`
	SPN    string   `json:"spn"`
	Class  string   `json:"class"`
	GID1   []byte   `json:"gid1,omitempty"`
	GID2   []byte   `json:"gid2,omitempty"`
	Access [][]byte `json:"access,omitempty"`
	K      []byte   `json:"k"`
	OPc    []byte   `json:"opc"`
	SEQ    uint64   `json:"seq,omitempty"`
}

func writeMsg(conn net.Conn, kind string, body any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	env, err := json.Marshal(envelope{Kind: kind, Body: payload})
	if err != nil {
		return err
	}
	if len(env) > maxMessage {
		return errors.New("message is too large")
	}
	frame := make([]byte, 4+len(env))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(env)))
	copy(frame[4:], env)
	_, err = conn.Write(frame)
	return err
}

func readMsg(conn net.Conn, kind string, body any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > maxMessage {
		return errors.New("message is too large")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return err
	}
	var env envelope
	if err := json.Unmarshal(buf, &env); err != nil {
		return err
	}
	if env.Kind == kindError {
		var dto errorDTO
		if err := json.Unmarshal(env.Body, &dto); err != nil {
			return err
		}
		if err := errFromCode(dto.Code); err != nil {
			return err
		}
		return fmt.Errorf("remote error %q", dto.Code)
	}
	if env.Kind != kind {
		return fmt.Errorf("unexpected message %s", env.Kind)
	}
	return json.Unmarshal(env.Body, body)
}

func errFromCode(code string) error {
	switch code {
	case "invalid-matching-id":
		return ErrInvalidMatchingID
	case "eid-mismatch":
		return ErrEIDMismatch
	case "no-profile":
		return ErrNoProfile
	case "untrusted-certificate":
		return ErrUntrustedCertificate
	case "bad-signature":
		return ErrBadSignature
	case "challenge":
		return ErrChallenge
	case "already-downloaded":
		return ErrAlreadyDownloaded
	case "no-identity":
		return ErrNoIdentity
	default:
		return nil
	}
}

func codeOf(err error) string {
	switch {
	case errors.Is(err, ErrInvalidMatchingID):
		return "invalid-matching-id"
	case errors.Is(err, ErrEIDMismatch):
		return "eid-mismatch"
	case errors.Is(err, ErrNoProfile):
		return "no-profile"
	case errors.Is(err, ErrUntrustedCertificate):
		return "untrusted-certificate"
	case errors.Is(err, ErrBadSignature):
		return "bad-signature"
	case errors.Is(err, ErrChallenge):
		return "challenge"
	case errors.Is(err, ErrAlreadyDownloaded):
		return "already-downloaded"
	case errors.Is(err, ErrNoIdentity):
		return "no-identity"
	default:
		return "error"
	}
}
