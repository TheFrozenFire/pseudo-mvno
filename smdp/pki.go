package smdp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"time"
)

// Authority is a GSMA certificate issuer. A CI signs an EUM and the SM-DP+
// certificates. An EUM signs an eUICC certificate.
type Authority struct {
	cert   *x509.Certificate
	key    *ecdsa.PrivateKey
	parent *Authority
}

// Certificate is the authority's own certificate.
func (a *Authority) Certificate() *x509.Certificate {
	if a == nil {
		return nil
	}
	return a.cert
}

// NewCI returns a self-signed GSMA certificate issuer.
func NewCI() (*Authority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "GSMA CI"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            1,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	cert, err := issue(template, template, key, &key.PublicKey)
	if err != nil {
		return nil, err
	}
	return &Authority{cert: cert, key: key}, nil
}

// EUM returns an eUICC manufacturer signed by this CI.
func (a *Authority) EUM() (*Authority, error) {
	if a == nil || a.parent != nil {
		return nil, fmt.Errorf("an EUM is signed by a CI")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "EUM"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	cert, err := issue(template, a.cert, a.key, &key.PublicKey)
	if err != nil {
		return nil, err
	}
	return &Authority{cert: cert, key: key, parent: a}, nil
}

// EUICC returns a card identity whose certificate subject serial number is eid.
func (a *Authority) EUICC(eid string) (Identity, error) {
	if a == nil || a.parent == nil || a.parent.parent != nil {
		return Identity{}, fmt.Errorf("an eUICC certificate is signed by an EUM")
	}
	if !thirtyTwoDigits(eid) {
		return Identity{}, fmt.Errorf("EID %q must be 32 digits", eid)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Identity{}, err
	}
	template := &x509.Certificate{
		Subject:     pkix.Name{CommonName: "eUICC", SerialNumber: eid},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cert, err := issue(template, a.cert, a.key, &key.PublicKey)
	if err != nil {
		return Identity{}, err
	}
	return Identity{
		EID:         eid,
		Certificate: cert,
		Chain:       []*x509.Certificate{a.cert},
		Roots:       []*x509.Certificate{a.parent.cert},
		Key:         key,
	}, nil
}

// DP is one SM-DP+. AuthKey signs the server authentication. PBKey signs the
// profile metadata and the bound package.
type DP struct {
	hostname string
	authCert *x509.Certificate
	authKey  *ecdsa.PrivateKey
	pbCert   *x509.Certificate
	pbKey    *ecdsa.PrivateKey
}

// DP returns the authentication and profile-binding certificates for hostname.
// Both are signed directly by this CI.
func (a *Authority) DP(hostname string) (*DP, error) {
	if a == nil || a.parent != nil {
		return nil, fmt.Errorf("an SM-DP+ certificate is signed by a CI")
	}
	if hostname == "" {
		return nil, fmt.Errorf("SM-DP+ hostname is empty")
	}
	authCert, authKey, err := dpCert(a, hostname)
	if err != nil {
		return nil, err
	}
	pbCert, pbKey, err := dpCert(a, hostname)
	if err != nil {
		return nil, err
	}
	return &DP{hostname: hostname, authCert: authCert, authKey: authKey, pbCert: pbCert, pbKey: pbKey}, nil
}

func dpCert(ci *Authority, hostname string) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		Subject:     pkix.Name{CommonName: hostname},
		DNSNames:    []string{hostname},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	cert, err := issue(template, ci.cert, ci.key, &key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

func issue(template, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, pub *ecdsa.PublicKey) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	if serial.Sign() == 0 {
		serial = big.NewInt(1)
	}
	template.SerialNumber = serial
	now := time.Now()
	template.NotBefore = now.Add(-time.Hour)
	template.NotAfter = now.Add(10 * 365 * 24 * time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, parentKey)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func thirtyTwoDigits(s string) bool {
	if len(s) != 32 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
