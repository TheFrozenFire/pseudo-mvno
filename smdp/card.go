package smdp

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"sync"
)

// Identity is the certificate and key an EUM gives one eUICC. The subject
// serial number of Certificate is the EID.
type Identity struct {
	EID         string
	Certificate *x509.Certificate
	Chain       []*x509.Certificate
	Roots       []*x509.Certificate
	Key         *ecdsa.PrivateKey
}

// Challenge is the nonce the eUICC sends at the start of a download.
type Challenge struct {
	Nonce []byte
}

// ServerAuth is the SM-DP+ authentication the card checks before it signs.
type ServerAuth struct {
	TransactionID   []byte
	EUICCChallenge  []byte
	ServerChallenge []byte
	Address         string
	Certificate     *x509.Certificate
	Signature       []byte
}

// ClientAuth is the eUICC authentication the SM-DP+ checks.
type ClientAuth struct {
	TransactionID   []byte
	ServerChallenge []byte
	Address         string
	MatchingID      string
	EID             string
	Certificate     []byte
	Chain           [][]byte
	Signature       []byte
}

// Metadata is the profile description shown before the package is released.
// It names the ICCID and the service provider. It does not carry a key.
type Metadata struct {
	TransactionID []byte
	ICCID         string
	SPN           string
	Certificate   *x509.Certificate
	Signature     []byte
}

// Prepare is the card's acceptance of that metadata.
type Prepare struct {
	TransactionID []byte
	ICCID         string
	Signature     []byte
}

// Package is the bound profile package, encrypted to the authenticated card.
type Package struct {
	TransactionID []byte
	Box           []byte
	Certificate   *x509.Certificate
	Signature     []byte
}

// BoundProfile is the profile a card recovered from a package.
type BoundProfile struct {
	ICCID  string
	IMSI   string
	MCCMNC string
	SPN    string
	Class  string
	GID1   []byte
	GID2   []byte
	Access [][]byte
	K      []byte
	OPc    []byte
	SEQ    uint64
}

// Peer is the eUICC side of one download.
type Peer interface {
	Begin(address string) (Challenge, error)
	AuthenticateServer(ServerAuth, string) (ClientAuth, error)
	Accept(Metadata) (Prepare, error)
	Load(Package) error
}

// Card is the eUICC's remote-provisioning state. Its private key does not leave.
type Card struct {
	eid     string
	key     *ecdsa.PrivateKey
	certDER []byte
	chain   [][]byte
	roots   *x509.CertPool

	mu              sync.Mutex
	address         string
	challenge       []byte
	transaction     []byte
	serverChallenge []byte
	accepted        bool
	loaded          *BoundProfile
}

// NewCard checks that id chains to a trusted CI and that the certificate's
// subject serial number is id.EID.
func NewCard(id Identity) (*Card, error) {
	if id.Certificate == nil || id.Key == nil {
		return nil, ErrNoIdentity
	}
	if id.EID != id.Certificate.Subject.SerialNumber || !thirtyTwoDigits(id.EID) {
		return nil, fmt.Errorf("certificate EID %q is not %q", id.Certificate.Subject.SerialNumber, id.EID)
	}
	pub, ok := id.Certificate.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(id.Key.Public()) {
		return nil, fmt.Errorf("certificate key does not match")
	}
	roots := x509.NewCertPool()
	for _, root := range id.Roots {
		roots.AddCert(root)
	}
	ints := x509.NewCertPool()
	for _, cert := range id.Chain {
		ints.AddCert(cert)
	}
	if _, err := id.Certificate.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: ints,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return nil, ErrUntrustedCertificate
	}
	chain := make([][]byte, len(id.Chain))
	for i, cert := range id.Chain {
		chain[i] = append([]byte(nil), cert.Raw...)
	}
	return &Card{
		eid:     id.EID,
		key:     id.Key,
		certDER: append([]byte(nil), id.Certificate.Raw...),
		chain:   chain,
		roots:   roots,
	}, nil
}

// EID returns the identifier carried in this card's certificate.
func (c *Card) EID() string {
	if c == nil {
		return ""
	}
	return c.eid
}

// Begin starts a session with address and returns a fresh challenge.
func (c *Card) Begin(address string) (Challenge, error) {
	if c == nil {
		return Challenge{}, ErrNoIdentity
	}
	if address == "" {
		return Challenge{}, fmt.Errorf("SM-DP+ address is empty")
	}
	nonce, err := random(16)
	if err != nil {
		return Challenge{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.address = address
	c.challenge = append([]byte(nil), nonce...)
	c.transaction = nil
	c.serverChallenge = nil
	c.accepted = false
	return Challenge{Nonce: append([]byte(nil), nonce...)}, nil
}

// AuthenticateServer checks the SM-DP+ certificate and signature, then signs
// the client authentication. The challenge is consumed.
func (c *Card) AuthenticateServer(auth ServerAuth, matchingID string) (ClientAuth, error) {
	if c == nil || c.key == nil {
		return ClientAuth{}, ErrNoIdentity
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.challenge) == 0 {
		return ClientAuth{}, ErrChallenge
	}
	if auth.Address != c.address || !same(auth.EUICCChallenge, c.challenge) {
		return ClientAuth{}, ErrChallenge
	}
	if err := verifyServerCert(c.roots, auth.Certificate, c.address); err != nil {
		return ClientAuth{}, err
	}
	signed, err := serverSigned(auth.TransactionID, auth.EUICCChallenge, auth.ServerChallenge, auth.Address)
	if err != nil {
		return ClientAuth{}, err
	}
	pub, ok := auth.Certificate.PublicKey.(*ecdsa.PublicKey)
	if !ok || !verifySig(pub, signed, auth.Signature) {
		return ClientAuth{}, ErrBadSignature
	}
	clientMsg, err := clientSigned(auth.TransactionID, auth.ServerChallenge, c.address, matchingID, c.eid)
	if err != nil {
		return ClientAuth{}, err
	}
	sig, err := sign(c.key, clientMsg)
	if err != nil {
		return ClientAuth{}, err
	}
	c.challenge = nil
	c.transaction = append([]byte(nil), auth.TransactionID...)
	c.serverChallenge = append([]byte(nil), auth.ServerChallenge...)
	return ClientAuth{
		TransactionID:   append([]byte(nil), auth.TransactionID...),
		ServerChallenge: append([]byte(nil), auth.ServerChallenge...),
		Address:         c.address,
		MatchingID:      matchingID,
		EID:             c.eid,
		Certificate:     append([]byte(nil), c.certDER...),
		Chain:           copyChain(c.chain),
		Signature:       sig,
	}, nil
}

// Accept checks the profile-binding signature over the metadata and signs the
// card's acceptance of that ICCID.
func (c *Card) Accept(meta Metadata) (Prepare, error) {
	if c == nil || c.key == nil {
		return Prepare{}, ErrNoIdentity
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !same(meta.TransactionID, c.transaction) || len(c.transaction) == 0 {
		return Prepare{}, ErrChallenge
	}
	if err := verifyServerCert(c.roots, meta.Certificate, c.address); err != nil {
		return Prepare{}, err
	}
	signed, err := metadataSigned(meta.TransactionID, meta.ICCID, meta.SPN)
	if err != nil {
		return Prepare{}, err
	}
	pub, ok := meta.Certificate.PublicKey.(*ecdsa.PublicKey)
	if !ok || !verifySig(pub, signed, meta.Signature) {
		return Prepare{}, ErrBadSignature
	}
	prepareMsg, err := prepareSigned(c.transaction, meta.ICCID)
	if err != nil {
		return Prepare{}, err
	}
	sig, err := sign(c.key, prepareMsg)
	if err != nil {
		return Prepare{}, err
	}
	c.accepted = true
	return Prepare{TransactionID: append([]byte(nil), c.transaction...), ICCID: meta.ICCID, Signature: sig}, nil
}

// Open verifies the package signature and decrypts it with this card's key.
func (c *Card) Open(pkg Package) (BoundProfile, error) {
	if c == nil || c.key == nil {
		return BoundProfile{}, ErrNoIdentity
	}
	c.mu.Lock()
	tx := append([]byte(nil), c.transaction...)
	address := c.address
	accepted := c.accepted
	roots := c.roots
	key := c.key
	c.mu.Unlock()
	if !accepted || !same(pkg.TransactionID, tx) {
		return BoundProfile{}, ErrChallenge
	}
	if err := verifyServerCert(roots, pkg.Certificate, address); err != nil {
		return BoundProfile{}, err
	}
	signed, err := packageSigned(pkg.TransactionID, pkg.Box)
	if err != nil {
		return BoundProfile{}, err
	}
	pub, ok := pkg.Certificate.PublicKey.(*ecdsa.PublicKey)
	if !ok || !verifySig(pub, signed, pkg.Signature) {
		return BoundProfile{}, ErrBadSignature
	}
	plain, err := openBox(key, pkg.TransactionID, pkg.Box)
	if err != nil {
		return BoundProfile{}, err
	}
	defer wipe(plain)
	var decoded plainProfile
	if err := json.Unmarshal(plain, &decoded); err != nil {
		return BoundProfile{}, err
	}
	return boundFrom(decoded), nil
}

// Load verifies the package and keeps the opened profile.
func (c *Card) Load(pkg Package) error {
	opened, err := c.Open(pkg)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.loaded = &opened
	c.mu.Unlock()
	return nil
}

// Profile returns the profile opened by Load.
func (c *Card) Profile() (BoundProfile, bool) {
	if c == nil {
		return BoundProfile{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loaded == nil {
		return BoundProfile{}, false
	}
	return copyBound(*c.loaded), true
}

func verifyServerCert(roots *x509.CertPool, cert *x509.Certificate, address string) error {
	if cert == nil || roots == nil {
		return ErrUntrustedCertificate
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return ErrUntrustedCertificate
	}
	if err := cert.VerifyHostname(address); err != nil {
		return ErrUntrustedCertificate
	}
	return nil
}

func boundFrom(p plainProfile) BoundProfile {
	return BoundProfile{
		ICCID: p.ICCID, IMSI: p.IMSI, MCCMNC: p.MCCMNC, SPN: p.SPN, Class: p.Class,
		GID1: append([]byte(nil), p.GID1...), GID2: append([]byte(nil), p.GID2...),
		Access: copyChain(p.Access), K: append([]byte(nil), p.K...), OPc: append([]byte(nil), p.OPc...),
		SEQ: p.SEQ,
	}
}

func copyBound(p BoundProfile) BoundProfile {
	p.GID1 = append([]byte(nil), p.GID1...)
	p.GID2 = append([]byte(nil), p.GID2...)
	p.Access = copyChain(p.Access)
	p.K = append([]byte(nil), p.K...)
	p.OPc = append([]byte(nil), p.OPc...)
	return p
}

func copyChain(in [][]byte) [][]byte {
	if in == nil {
		return nil
	}
	out := make([][]byte, len(in))
	for i, b := range in {
		out[i] = append([]byte(nil), b...)
	}
	return out
}
