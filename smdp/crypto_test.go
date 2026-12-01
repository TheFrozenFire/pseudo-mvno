package smdp

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
)

func TestPackageOpensOnlyForTheCardKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tx := bytes.Repeat([]byte{0x07}, 16)
	plain := []byte("subscriber-key-0123456789abcdef")
	box, err := seal(&key.PublicKey, tx, plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(box, plain) {
		t.Fatal("plaintext is in the package")
	}
	got, err := openBox(key, tx, box)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("opened %q", got)
	}
	if _, err := openBox(other, tx, box); err == nil {
		t.Fatal("another key opened the package")
	}
}
