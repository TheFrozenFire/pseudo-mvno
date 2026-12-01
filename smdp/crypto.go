package smdp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
)

func serverSigned(tx, euiccChallenge, serverChallenge []byte, address string) ([]byte, error) {
	b, err := fixed("rsp server authentication v1", tx, euiccChallenge, serverChallenge)
	if err != nil {
		return nil, err
	}
	return appendString(b, address)
}

func clientSigned(tx, serverChallenge []byte, address, matchingID, eid string) ([]byte, error) {
	if len(tx) != 16 || len(serverChallenge) != 16 {
		return nil, ErrChallenge
	}
	b := prefix("rsp client authentication v1")
	b = append(b, tx...)
	b = append(b, serverChallenge...)
	b, err := appendString(b, address)
	if err != nil {
		return nil, err
	}
	b, err = appendString(b, matchingID)
	if err != nil {
		return nil, err
	}
	return appendString(b, eid)
}

func metadataSigned(tx []byte, iccid, spn string) ([]byte, error) {
	if len(tx) != 16 {
		return nil, ErrChallenge
	}
	b := prefix("rsp profile metadata v1")
	b = append(b, tx...)
	b, err := appendString(b, iccid)
	if err != nil {
		return nil, err
	}
	return appendString(b, spn)
}

func prepareSigned(tx []byte, iccid string) ([]byte, error) {
	if len(tx) != 16 {
		return nil, ErrChallenge
	}
	b := prefix("rsp prepare download v1")
	b = append(b, tx...)
	return appendString(b, iccid)
}

func packageSigned(tx, box []byte) ([]byte, error) {
	if len(tx) != 16 {
		return nil, ErrChallenge
	}
	b := prefix("rsp bound profile v1")
	b = append(b, tx...)
	b = append(b, box...)
	return b, nil
}

func fixed(domain string, parts ...[]byte) ([]byte, error) {
	b := prefix(domain)
	for _, part := range parts {
		if len(part) != 16 {
			return nil, ErrChallenge
		}
		b = append(b, part...)
	}
	return b, nil
}

func prefix(domain string) []byte {
	b := append([]byte{}, domain...)
	return append(b, 1)
}

func appendString(b []byte, s string) ([]byte, error) {
	if len(s) > 65535 {
		return nil, fmt.Errorf("field is too long")
	}
	var n [2]byte
	binary.BigEndian.PutUint16(n[:], uint16(len(s)))
	b = append(b, n[:]...)
	return append(b, s...), nil
}

func sign(key *ecdsa.PrivateKey, msg []byte) ([]byte, error) {
	sum := sha256.Sum256(msg)
	return ecdsa.SignASN1(rand.Reader, key, sum[:])
}

func verifySig(pub *ecdsa.PublicKey, msg, sig []byte) bool {
	if pub == nil || len(sig) == 0 {
		return false
	}
	sum := sha256.Sum256(msg)
	return ecdsa.VerifyASN1(pub, sum[:], sig)
}

func same(a, b []byte) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare(a, b) == 1
}

func random(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}

// seal encrypts plaintext to recipient. The box is the ephemeral P-256 public
// key, a 12-byte nonce, and the AES-256-GCM ciphertext. The key is HKDF-SHA256
// of the ECDH secret, with the transaction ID as salt.
func seal(recipient *ecdsa.PublicKey, transaction, plaintext []byte) ([]byte, error) {
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	remote, err := recipient.ECDH()
	if err != nil {
		return nil, err
	}
	secret, err := eph.ECDH(remote)
	if err != nil {
		return nil, err
	}
	defer wipe(secret)
	key, err := hkdf.Key(sha256.New, secret, transaction, "rsp bound profile", 32)
	if err != nil {
		return nil, err
	}
	defer wipe(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	pub := eph.PublicKey().Bytes()
	if len(pub) != 65 {
		return nil, fmt.Errorf("ephemeral key is %d bytes", len(pub))
	}
	box := make([]byte, 0, len(pub)+len(nonce)+len(plaintext)+gcm.Overhead())
	box = append(box, pub...)
	box = append(box, nonce...)
	return gcm.Seal(box, nonce, plaintext, nil), nil
}

func openBox(key *ecdsa.PrivateKey, transaction, box []byte) ([]byte, error) {
	if key == nil || len(box) < 65+12+16 {
		return nil, fmt.Errorf("bound profile cannot be opened")
	}
	eph, err := ecdh.P256().NewPublicKey(box[:65])
	if err != nil {
		return nil, fmt.Errorf("bound profile cannot be opened")
	}
	priv, err := key.ECDH()
	if err != nil {
		return nil, err
	}
	secret, err := priv.ECDH(eph)
	if err != nil {
		return nil, fmt.Errorf("bound profile cannot be opened")
	}
	defer wipe(secret)
	aesKey, err := hkdf.Key(sha256.New, secret, transaction, "rsp bound profile", 32)
	if err != nil {
		return nil, err
	}
	defer wipe(aesKey)
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, box[65:65+gcm.NonceSize()], box[65+gcm.NonceSize():], nil)
	if err != nil {
		return nil, fmt.Errorf("bound profile cannot be opened")
	}
	return plain, nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
