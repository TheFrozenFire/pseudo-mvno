// Package aka is EPS authentication and key agreement.
//
// MILENAGE (3GPP TS 35.206) derives the authentication vector from the
// subscriber key. KASME (3GPP TS 33.401 Annex A.2) is the key the handset
// and the tower each compute from that vector. CK and IK stay off the
// Diameter path: with the AMF separation bit set they do not leave the
// home service, and the handset derives them inside the eUICC.
package aka

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
)

const (
	// INDBits is the width of the index inside a 48-bit sequence number.
	INDBits = 5
	// Indices is the USIM array length for a 5-bit index.
	Indices = 1 << INDBits
	// Delta is the largest forward jump of SEQ the USIM accepts.
	Delta = 1 << 28
	// AgeLimit is the oldest SEQ, relative to the highest accepted SEQ, that the USIM still accepts.
	AgeLimit = 1 << 28
)

// seqBits is the width of SEQ. SEQ and IND fill the 48-bit sequence number.
const seqBits = 48 - INDBits

// EPSAMF is the authentication management field for an EPS vector.
// Bit 0 of the AMF, numbered as the most significant bit, is the separation bit.
var EPSAMF = []byte{0x80, 0x00}

// Output is one MILENAGE evaluation.
// AK is f5. AKStar is f5*, used only to conceal the sequence number in AUTS.
type Output struct {
	MACA   []byte
	MACS   []byte
	RES    []byte
	CK     []byte
	IK     []byte
	AK     []byte
	AKStar []byte
}

// OPc derives the operator variant from OP and K: OP ⊕ AES-128(K, OP).
func OPc(k, op []byte) ([]byte, error) {
	if err := keyRand(k, op); err != nil {
		return nil, err
	}
	enc, err := aesEncrypt(k, op)
	if err != nil {
		return nil, err
	}
	return xor(enc, op), nil
}

// Compute evaluates f1, f1*, f2, f3, f4, f5 and f5*.
// sqn is 6 bytes, amf is 2 bytes, and k, opc and rand are 16 bytes.
func Compute(k, opc, rand, sqn, amf []byte) (Output, error) {
	if err := keyRand(k, opc); err != nil {
		return Output{}, err
	}
	if len(rand) != 16 {
		return Output{}, fmt.Errorf("RAND is %d bytes", len(rand))
	}
	if len(sqn) != 6 {
		return Output{}, fmt.Errorf("SQN is %d bytes", len(sqn))
	}
	if len(amf) != 2 {
		return Output{}, fmt.Errorf("AMF is %d bytes", len(amf))
	}
	temp, err := aesEncrypt(k, xor(rand, opc))
	if err != nil {
		return Output{}, err
	}

	in1 := make([]byte, 16)
	copy(in1[0:6], sqn)
	copy(in1[8:14], sqn)
	in1[6], in1[7] = amf[0], amf[1]
	in1[14], in1[15] = amf[0], amf[1]
	out1 := xor(in1, opc)
	out1 = rotate(out1, 8)
	out1, err = aesEncrypt(k, xor(out1, temp))
	if err != nil {
		return Output{}, err
	}
	out1 = xor(out1, opc)

	// The byte shift is the MILENAGE left rotation: r2 = 0, r3 = 32, r4 = 64, r5 = 96.
	out2, err := mix(k, opc, temp, 0, 1)
	if err != nil {
		return Output{}, err
	}
	out3, err := mix(k, opc, temp, 4, 2)
	if err != nil {
		return Output{}, err
	}
	out4, err := mix(k, opc, temp, 8, 4)
	if err != nil {
		return Output{}, err
	}
	out5, err := mix(k, opc, temp, 12, 8)
	if err != nil {
		return Output{}, err
	}

	return Output{
		MACA:   append([]byte(nil), out1[0:8]...),
		MACS:   append([]byte(nil), out1[8:16]...),
		RES:    append([]byte(nil), out2[8:16]...),
		CK:     append([]byte(nil), out3...),
		IK:     append([]byte(nil), out4...),
		AK:     append([]byte(nil), out2[0:6]...),
		AKStar: append([]byte(nil), out5[0:6]...),
	}, nil
}

// KASME derives the 32-byte ASME key.
// snid is the 3-byte serving-network identity. sqnXorAK is the first 6 bytes of AUTN.
func KASME(ck, ik, snid, sqnXorAK []byte) ([]byte, error) {
	if len(ck) != 16 || len(ik) != 16 {
		return nil, errors.New("CK and IK are 16 bytes")
	}
	if len(snid) != 3 {
		return nil, fmt.Errorf("SN id is %d bytes", len(snid))
	}
	if len(sqnXorAK) != 6 {
		return nil, fmt.Errorf("SQN ⊕ AK is %d bytes", len(sqnXorAK))
	}
	key := make([]byte, 0, 32)
	key = append(key, ck...)
	key = append(key, ik...)
	s := make([]byte, 0, 1+3+2+6+2)
	s = append(s, 0x10)
	s = append(s, snid...)
	s = append(s, 0x00, 0x03)
	s = append(s, sqnXorAK...)
	s = append(s, 0x00, 0x06)
	mac := hmac.New(sha256.New, key)
	mac.Write(s)
	return mac.Sum(nil), nil
}

// EncodeSQN packs SEQ and IND into the 6-byte sequence number.
func EncodeSQN(seq, ind uint64) ([]byte, error) {
	if ind >= Indices || seq >= 1<<seqBits {
		return nil, errors.New("sequence number is out of range")
	}
	v := seq<<INDBits | ind
	out := make([]byte, 6)
	out[0] = byte(v >> 40)
	out[1] = byte(v >> 32)
	out[2] = byte(v >> 24)
	out[3] = byte(v >> 16)
	out[4] = byte(v >> 8)
	out[5] = byte(v)
	return out, nil
}

// DecodeSQN splits a 6-byte sequence number into SEQ and IND.
func DecodeSQN(sqn []byte) (seq, ind uint64, err error) {
	if len(sqn) != 6 {
		return 0, 0, fmt.Errorf("SQN is %d bytes", len(sqn))
	}
	v := uint64(sqn[0])<<40 | uint64(sqn[1])<<32 | uint64(sqn[2])<<24 |
		uint64(sqn[3])<<16 | uint64(sqn[4])<<8 | uint64(sqn[5])
	return v >> INDBits, v & (Indices - 1), nil
}

// Accept reports whether seq at ind is fresh for the USIM array and, when it is, records it.
// A rejected sequence number leaves the array unchanged.
func Accept(seqs *[Indices]uint64, seq, ind uint64) bool {
	if seqs == nil || ind >= Indices || seq >= 1<<seqBits {
		return false
	}
	max := highest(*seqs).seq
	if seq > max && seq-max > Delta {
		return false
	}
	if max > seq && max-seq >= AgeLimit {
		return false
	}
	if seq <= seqs[ind] {
		return false
	}
	seqs[ind] = seq
	return true
}

// Highest is the largest SEQ in the array and the index that holds it.
// The index is 0 when every entry is zero.
func Highest(seqs [Indices]uint64) (seq, ind uint64) {
	h := highest(seqs)
	return h.seq, h.ind
}

type peak struct {
	seq uint64
	ind uint64
}

func highest(seqs [Indices]uint64) peak {
	var h peak
	for i, s := range seqs {
		if s > h.seq {
			h.seq = s
			h.ind = uint64(i)
		}
	}
	return h
}

// mix applies one MILENAGE rotation. shift is the left rotation in bytes.
// The constant lives in the least significant byte, so it is applied after the rotation.
func mix(k, opc, temp []byte, shift int, constant byte) ([]byte, error) {
	in := rotate(xor(temp, opc), shift)
	in[15] ^= constant
	out, err := aesEncrypt(k, in)
	if err != nil {
		return nil, err
	}
	return xor(out, opc), nil
}

func rotate(in []byte, shift int) []byte {
	out := make([]byte, 16)
	for i := range out {
		out[i] = in[(i+shift)%16]
	}
	return out
}

func xor(a, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}

func aesEncrypt(k, in []byte) ([]byte, error) {
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 16)
	block.Encrypt(out, in)
	return out, nil
}

func keyRand(k, other []byte) error {
	if len(k) != 16 || len(other) != 16 {
		return errors.New("K and OPc are 16 bytes")
	}
	return nil
}
