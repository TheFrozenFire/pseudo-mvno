package smdp

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"sync"
)

// Order is one profile an SM-DP+ will release for a matching ID.
// BoundEID is the eUICC the order was prepared for. K and OPc stay on the
// server until the package is encrypted to that card.
type Order struct {
	MatchingID string
	ICCID      string
	IMSI       string
	BoundEID   string
	MCCMNC     string
	SPN        string
	Class      string
	GID1       []byte
	GID2       []byte
	Access     [][]byte
	K          []byte
	OPc        []byte
	SEQ        uint64
}

type storedOrder struct {
	order  Order
	issued bool
}

// Server is an SM-DP+. ServeConn is one download session on an existing connection.
type Server struct {
	hostname string
	dp       *DP
	roots    *x509.CertPool

	mu       sync.Mutex
	orders   map[string]storedOrder
	sessions int
}

// Deployment is one CI, the EUM it signed, and the SM-DP+ the handset dials.
type Deployment struct {
	server *Server
	eum    *Authority
}

// Deploy issues a CI, an EUM, and an SM-DP+ for hostname, and loads orders.
func Deploy(hostname string, orders ...Order) (*Deployment, error) {
	ci, err := NewCI()
	if err != nil {
		return nil, err
	}
	eum, err := ci.EUM()
	if err != nil {
		return nil, err
	}
	dp, err := ci.DP(hostname)
	if err != nil {
		return nil, err
	}
	server, err := NewServer(hostname, dp, []*x509.Certificate{ci.Certificate()}, orders...)
	if err != nil {
		return nil, err
	}
	return &Deployment{server: server, eum: eum}, nil
}

// Server is the SM-DP+ the handset connects to.
func (d *Deployment) Server() *Server {
	if d == nil {
		return nil
	}
	return d.server
}

// Identity issues an eUICC certificate for eid from this deployment's EUM.
func (d *Deployment) Identity(eid string) (Identity, error) {
	if d == nil || d.eum == nil {
		return Identity{}, ErrNoIdentity
	}
	return d.eum.EUICC(eid)
}

// NewServer returns an SM-DP+ that trusts roots as GSMA CIs.
func NewServer(hostname string, dp *DP, roots []*x509.Certificate, orders ...Order) (*Server, error) {
	if hostname == "" || dp == nil || dp.hostname != hostname {
		return nil, fmt.Errorf("SM-DP+ hostname does not match its certificate")
	}
	if len(roots) == 0 {
		return nil, fmt.Errorf("no trusted CI")
	}
	pool := x509.NewCertPool()
	for _, root := range roots {
		pool.AddCert(root)
	}
	stored := make(map[string]storedOrder, len(orders))
	for _, order := range orders {
		if order.MatchingID == "" {
			return nil, fmt.Errorf("matching ID is empty")
		}
		if _, ok := stored[order.MatchingID]; ok {
			return nil, fmt.Errorf("duplicate matching ID %q", order.MatchingID)
		}
		stored[order.MatchingID] = storedOrder{order: copyOrder(order)}
	}
	return &Server{hostname: hostname, dp: dp, roots: pool, orders: stored}, nil
}

// Sessions is how many connections this SM-DP+ has accepted, including ones
// that failed authentication.
func (s *Server) Sessions() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions
}

// ServeConn runs one download. The matching ID is spent when the package is sent.
func (s *Server) ServeConn(conn net.Conn) error {
	defer conn.Close()
	s.mu.Lock()
	s.sessions++
	s.mu.Unlock()

	var init initiateDTO
	if err := readMsg(conn, kindInitiate, &init); err != nil {
		return err
	}
	if init.Address != s.hostname || len(init.Challenge) != 16 {
		return s.refuse(conn, ErrChallenge)
	}
	tx, err := random(16)
	if err != nil {
		return err
	}
	serverChallenge, err := random(16)
	if err != nil {
		return err
	}
	signed, err := serverSigned(tx, init.Challenge, serverChallenge, s.hostname)
	if err != nil {
		return err
	}
	sig, err := sign(s.dp.authKey, signed)
	if err != nil {
		return err
	}
	if err := writeMsg(conn, kindServerAuth, serverAuthDTO{
		TransactionID: tx, EUICCChallenge: init.Challenge, ServerChallenge: serverChallenge,
		Address: s.hostname, Certificate: s.dp.authCert.Raw, Signature: sig,
	}); err != nil {
		return err
	}

	var client clientAuthDTO
	if err := readMsg(conn, kindClientAuth, &client); err != nil {
		return err
	}
	leaf, order, err := s.authenticateClient(tx, serverChallenge, client)
	if err != nil {
		return s.refuse(conn, err)
	}
	metaSigned, err := metadataSigned(tx, order.ICCID, order.SPN)
	if err != nil {
		return err
	}
	metaSig, err := sign(s.dp.pbKey, metaSigned)
	if err != nil {
		return err
	}
	if err := writeMsg(conn, kindMetadata, metadataDTO{
		TransactionID: tx, ICCID: order.ICCID, SPN: order.SPN,
		Certificate: s.dp.pbCert.Raw, Signature: metaSig,
	}); err != nil {
		return err
	}

	var prep prepareDTO
	if err := readMsg(conn, kindPrepare, &prep); err != nil {
		return err
	}
	if err := verifyPrepare(leaf, tx, order, prep); err != nil {
		return s.refuse(conn, err)
	}
	pkg, err := s.issue(leaf, tx, order)
	if err != nil {
		return s.refuse(conn, err)
	}
	if err := writeMsg(conn, kindPackage, pkg); err != nil {
		s.unclaim(order.MatchingID)
		return err
	}
	var note notifyDTO
	if err := readMsg(conn, kindNotify, &note); err != nil {
		return err
	}
	if !same(note.TransactionID, tx) || note.ICCID != order.ICCID {
		return ErrChallenge
	}
	return nil
}

func (s *Server) refuse(conn net.Conn, reason error) error {
	_ = writeMsg(conn, kindError, errorDTO{Code: codeOf(reason)})
	return reason
}

func (s *Server) authenticateClient(tx, serverChallenge []byte, msg clientAuthDTO) (*x509.Certificate, Order, error) {
	if len(msg.Certificate) == 0 {
		return nil, Order{}, ErrNoIdentity
	}
	leaf, err := s.verifyEUICC(msg.Certificate, msg.Chain)
	if err != nil {
		return nil, Order{}, err
	}
	signed, err := clientSigned(msg.TransactionID, msg.ServerChallenge, msg.Address, msg.MatchingID, msg.EID)
	if err != nil {
		return nil, Order{}, err
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !verifySig(pub, signed, msg.Signature) {
		return nil, Order{}, ErrBadSignature
	}
	if !same(msg.TransactionID, tx) || !same(msg.ServerChallenge, serverChallenge) {
		return nil, Order{}, ErrChallenge
	}
	if msg.Address != s.hostname {
		return nil, Order{}, ErrUntrustedCertificate
	}
	s.mu.Lock()
	stored, ok := s.orders[msg.MatchingID]
	s.mu.Unlock()
	if !ok {
		return nil, Order{}, ErrInvalidMatchingID
	}
	if stored.order.ICCID == "" {
		return nil, Order{}, ErrNoProfile
	}
	if msg.EID != leaf.Subject.SerialNumber || leaf.Subject.SerialNumber != stored.order.BoundEID {
		return nil, Order{}, ErrEIDMismatch
	}
	if stored.issued {
		return nil, Order{}, ErrAlreadyDownloaded
	}
	return leaf, stored.order, nil
}

func (s *Server) verifyEUICC(leafDER []byte, chain [][]byte) (*x509.Certificate, error) {
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, ErrUntrustedCertificate
	}
	ints := x509.NewCertPool()
	for _, der := range chain {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, ErrUntrustedCertificate
		}
		ints.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         s.roots,
		Intermediates: ints,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return nil, ErrUntrustedCertificate
	}
	return leaf, nil
}

func verifyPrepare(leaf *x509.Certificate, tx []byte, order Order, prep prepareDTO) error {
	signed, err := prepareSigned(prep.TransactionID, prep.ICCID)
	if err != nil {
		return err
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !verifySig(pub, signed, prep.Signature) {
		return ErrBadSignature
	}
	if !same(prep.TransactionID, tx) || prep.ICCID != order.ICCID {
		return ErrBadSignature
	}
	return nil
}

func (s *Server) issue(leaf *x509.Certificate, tx []byte, order Order) (packageDTO, error) {
	s.mu.Lock()
	stored, ok := s.orders[order.MatchingID]
	if !ok || stored.issued {
		s.mu.Unlock()
		if !ok {
			return packageDTO{}, ErrInvalidMatchingID
		}
		return packageDTO{}, ErrAlreadyDownloaded
	}
	stored.issued = true
	s.orders[order.MatchingID] = stored
	s.mu.Unlock()

	plain, err := json.Marshal(plainProfile{
		ICCID: order.ICCID, IMSI: order.IMSI, MCCMNC: order.MCCMNC, SPN: order.SPN, Class: order.Class,
		GID1: order.GID1, GID2: order.GID2, Access: order.Access, K: order.K, OPc: order.OPc, SEQ: order.SEQ,
	})
	if err != nil {
		s.unclaim(order.MatchingID)
		return packageDTO{}, err
	}
	defer wipe(plain)
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		s.unclaim(order.MatchingID)
		return packageDTO{}, ErrUntrustedCertificate
	}
	box, err := seal(pub, tx, plain)
	if err != nil {
		s.unclaim(order.MatchingID)
		return packageDTO{}, err
	}
	signed, err := packageSigned(tx, box)
	if err != nil {
		s.unclaim(order.MatchingID)
		return packageDTO{}, err
	}
	sig, err := sign(s.dp.pbKey, signed)
	if err != nil {
		s.unclaim(order.MatchingID)
		return packageDTO{}, err
	}
	return packageDTO{TransactionID: append([]byte(nil), tx...), Box: box, Certificate: s.dp.pbCert.Raw, Signature: sig}, nil
}

func (s *Server) unclaim(matchingID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, ok := s.orders[matchingID]
	if !ok {
		return
	}
	stored.issued = false
	s.orders[matchingID] = stored
}

func copyOrder(o Order) Order {
	o.GID1 = append([]byte(nil), o.GID1...)
	o.GID2 = append([]byte(nil), o.GID2...)
	o.K = append([]byte(nil), o.K...)
	o.OPc = append([]byte(nil), o.OPc...)
	o.Access = copyChain(o.Access)
	return o
}
