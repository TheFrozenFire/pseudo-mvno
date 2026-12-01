package smdp

import (
	"crypto/x509"
	"errors"
	"net"
)

// Exchange is the LPA side of one download. It closes conn when it returns.
// Metadata names the profile. The package is delivered to card and is not returned.
func Exchange(conn net.Conn, card Peer, address, matchingID string) (Metadata, error) {
	defer conn.Close()
	if card == nil {
		return Metadata{}, ErrNoIdentity
	}
	challenge, err := card.Begin(address)
	if err != nil {
		return Metadata{}, err
	}
	if err := writeMsg(conn, kindInitiate, initiateDTO{Address: address, Challenge: challenge.Nonce}); err != nil {
		return Metadata{}, err
	}
	var server serverAuthDTO
	if err := readMsg(conn, kindServerAuth, &server); err != nil {
		return Metadata{}, err
	}
	cert, err := x509.ParseCertificate(server.Certificate)
	if err != nil {
		return Metadata{}, ErrUntrustedCertificate
	}
	client, err := card.AuthenticateServer(ServerAuth{
		TransactionID:   server.TransactionID,
		EUICCChallenge:  server.EUICCChallenge,
		ServerChallenge: server.ServerChallenge,
		Address:         server.Address,
		Certificate:     cert,
		Signature:       server.Signature,
	}, matchingID)
	if errors.Is(err, ErrNoIdentity) {
		if werr := writeMsg(conn, kindClientAuth, clientAuthDTO{}); werr != nil {
			return Metadata{}, werr
		}
		var discarded metadataDTO
		rerr := readMsg(conn, kindMetadata, &discarded)
		if rerr == nil {
			return Metadata{}, ErrNoIdentity
		}
		return Metadata{}, rerr
	}
	if err != nil {
		return Metadata{}, err
	}
	if err := writeMsg(conn, kindClientAuth, clientAuthDTO{
		TransactionID: client.TransactionID, ServerChallenge: client.ServerChallenge,
		Address: client.Address, MatchingID: client.MatchingID, EID: client.EID,
		Certificate: client.Certificate, Chain: client.Chain, Signature: client.Signature,
	}); err != nil {
		return Metadata{}, err
	}
	var meta metadataDTO
	if err := readMsg(conn, kindMetadata, &meta); err != nil {
		return Metadata{}, err
	}
	pb, err := x509.ParseCertificate(meta.Certificate)
	if err != nil {
		return Metadata{}, ErrUntrustedCertificate
	}
	view := Metadata{
		TransactionID: meta.TransactionID, ICCID: meta.ICCID, SPN: meta.SPN,
		Certificate: pb, Signature: meta.Signature,
	}
	prepare, err := card.Accept(view)
	if err != nil {
		return Metadata{}, err
	}
	if err := writeMsg(conn, kindPrepare, prepareDTO{
		TransactionID: prepare.TransactionID, ICCID: prepare.ICCID, Signature: prepare.Signature,
	}); err != nil {
		return Metadata{}, err
	}
	var pkg packageDTO
	if err := readMsg(conn, kindPackage, &pkg); err != nil {
		return Metadata{}, err
	}
	pkgCert, err := x509.ParseCertificate(pkg.Certificate)
	if err != nil {
		return Metadata{}, ErrUntrustedCertificate
	}
	if err := card.Load(Package{
		TransactionID: pkg.TransactionID, Box: pkg.Box, Certificate: pkgCert, Signature: pkg.Signature,
	}); err != nil {
		return Metadata{}, err
	}
	if err := writeMsg(conn, kindNotify, notifyDTO{TransactionID: meta.TransactionID, ICCID: meta.ICCID}); err != nil {
		return Metadata{}, err
	}
	return view, nil
}
