package smdp_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"reflect"
	"testing"

	"github.com/TheFrozenFire/pseudo-mvno/link"
	"github.com/TheFrozenFire/pseudo-mvno/smdp"
)

const (
	host  = "smdp.mvno.test"
	eid   = "89049032000000000000000000000001"
	other = "89049032000000000000000000000002"
	iccid = "8900101200000000002"
	imsi  = "001010000000002"
)

func TestActivationAuthenticatesTheCardAndReleasesTheProfile(t *testing.T) {
	order := testOrder(eid)
	dep, card := provisioned(t, order)
	kept := &keep{Card: card}
	meta, err := dial(t, dep.Server(), kept, order.MatchingID)
	if err != nil {
		t.Fatal(err)
	}
	if meta.ICCID != iccid || meta.SPN != "MVNO" {
		t.Fatalf("metadata %+v", meta)
	}
	assertNoKeyFields(t, meta)
	if bytes.Contains(kept.pkg.Box, order.K) || bytes.Contains(kept.pkg.Box, order.OPc) || bytes.Contains(kept.pkg.Box, []byte(imsi)) {
		t.Fatal("package exposes the subscriber key or the IMSI")
	}
	got, ok := card.Profile()
	if !ok || got.ICCID != iccid || got.SPN != "MVNO" || got.IMSI != imsi {
		t.Fatalf("profile %+v", got)
	}
	if !bytes.Equal(got.K, order.K) || !bytes.Equal(got.OPc, order.OPc) {
		t.Fatal("opened profile does not carry the subscriber key")
	}
	if _, err := dial(t, dep.Server(), card, order.MatchingID); !errors.Is(err, smdp.ErrAlreadyDownloaded) {
		t.Fatalf("second download: %v", err)
	}
	if dep.Server().Sessions() != 2 {
		t.Fatalf("sessions %d", dep.Server().Sessions())
	}

	otherCard := mustCard(t, dep, other)
	if _, err := otherCard.Open(kept.pkg); err == nil {
		t.Fatal("another card opened the package")
	}
}

func TestAFailedPackageWriteDoesNotSpendTheMatchingID(t *testing.T) {
	order := testOrder(eid)
	dep, card := provisioned(t, order)
	left, right := link.Pipe(link.Params{})
	errc := make(chan error, 1)
	go func() {
		errc <- dep.Server().ServeConn(&failWrite{Conn: right, at: 3})
	}()
	if _, err := smdp.Exchange(left, card, host, order.MatchingID); err == nil {
		t.Fatal("download succeeded")
	}
	if err := <-errc; err == nil {
		t.Fatal("server accepted a package it did not send")
	}
	if _, ok := card.Profile(); ok {
		t.Fatal("card kept a package that was not sent")
	}
	if _, err := dial(t, dep.Server(), card, order.MatchingID); err != nil {
		t.Fatal(err)
	}
}

type failWrite struct {
	net.Conn
	n  int
	at int
}

func (f *failWrite) Write(p []byte) (int, error) {
	f.n++
	if f.n == f.at {
		return 0, io.ErrClosedPipe
	}
	return f.Conn.Write(p)
}

func TestServerRejectsAnEUICCFromAnotherCI(t *testing.T) {
	dep, err := smdp.Deploy(host, testOrder(eid))
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := smdp.NewCI()
	if err != nil {
		t.Fatal(err)
	}
	eum, err := foreign.EUM()
	if err != nil {
		t.Fatal(err)
	}
	id, err := eum.EUICC(eid)
	if err != nil {
		t.Fatal(err)
	}
	card, err := smdp.NewCard(id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dial(t, dep.Server(), card, "match-1"); !errors.Is(err, smdp.ErrUntrustedCertificate) {
		t.Fatalf("download: %v", err)
	}
	if _, ok := card.Profile(); ok {
		t.Fatal("profile was released")
	}
	good := mustCard(t, dep, eid)
	if _, err := dial(t, dep.Server(), good, "match-1"); err != nil {
		t.Fatal(err)
	}
	if dep.Server().Sessions() != 2 {
		t.Fatalf("sessions %d", dep.Server().Sessions())
	}
}

func TestCardRejectsAnSMDPFromAnotherCI(t *testing.T) {
	dep, card := provisioned(t, testOrder(eid))
	hostile, err := smdp.NewCI()
	if err != nil {
		t.Fatal(err)
	}
	dp, err := hostile.DP(host)
	if err != nil {
		t.Fatal(err)
	}
	server, err := smdp.NewServer(host, dp, []*x509.Certificate{hostile.Certificate()}, testOrder(eid))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dial(t, server, card, "match-1"); !errors.Is(err, smdp.ErrUntrustedCertificate) {
		t.Fatalf("download: %v", err)
	}
	if _, ok := card.Profile(); ok {
		t.Fatal("profile was installed")
	}
	if server.Sessions() != 1 {
		t.Fatalf("sessions %d", server.Sessions())
	}
	if _, err := dial(t, dep.Server(), card, "match-1"); err != nil {
		t.Fatal(err)
	}
}

func TestTamperedServerSignatureIsRejected(t *testing.T) {
	dep, card := provisioned(t, testOrder(eid))
	if _, err := dial(t, dep.Server(), tamperSig{Card: card}, "match-1"); !errors.Is(err, smdp.ErrBadSignature) {
		t.Fatalf("download: %v", err)
	}
	if _, ok := card.Profile(); ok {
		t.Fatal("profile was installed")
	}
	if _, err := dial(t, dep.Server(), card, "match-1"); err != nil {
		t.Fatal(err)
	}
}

func TestTamperedClientEIDIsRejected(t *testing.T) {
	dep, card := provisioned(t, testOrder(eid))
	if _, err := dial(t, dep.Server(), &flipEID{Card: card}, "match-1"); !errors.Is(err, smdp.ErrBadSignature) {
		t.Fatalf("download: %v", err)
	}
	if _, err := dial(t, dep.Server(), card, "match-1"); err != nil {
		t.Fatal(err)
	}
}

func TestReplayedClientAuthenticationIsRejected(t *testing.T) {
	dep, card := provisioned(t, testOrder(eid))
	peer := &replay{Card: card}
	if _, err := dial(t, dep.Server(), peer, "match-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := dial(t, dep.Server(), peer, "match-1"); !errors.Is(err, smdp.ErrChallenge) {
		t.Fatalf("replay: %v", err)
	}
}

func TestOrderBoundToAnotherEIDIsRefused(t *testing.T) {
	dep, err := smdp.Deploy(host, testOrder(other))
	if err != nil {
		t.Fatal(err)
	}
	card := mustCard(t, dep, eid)
	if _, err := dial(t, dep.Server(), card, "match-1"); !errors.Is(err, smdp.ErrEIDMismatch) {
		t.Fatalf("download: %v", err)
	}
	if _, ok := card.Profile(); ok {
		t.Fatal("profile was installed")
	}
}

func TestUnknownMatchingIDDoesNotReleaseAProfile(t *testing.T) {
	dep, card := provisioned(t, testOrder(eid))
	if _, err := dial(t, dep.Server(), card, "missing"); !errors.Is(err, smdp.ErrInvalidMatchingID) {
		t.Fatalf("download: %v", err)
	}
	if _, err := dial(t, dep.Server(), card, "match-1"); err != nil {
		t.Fatal(err)
	}
}

func TestAnEmptyOrderIsNoProfileBeforeTheEIDCheck(t *testing.T) {
	order := testOrder(other)
	order.ICCID = ""
	dep, card := provisioned(t, order)
	if _, err := dial(t, dep.Server(), card, "match-1"); !errors.Is(err, smdp.ErrNoProfile) {
		t.Fatalf("download: %v", err)
	}
	if _, ok := card.Profile(); ok {
		t.Fatal("profile was installed")
	}
}

func TestCertificateSubjectSerialNumberIsTheEID(t *testing.T) {
	dep, err := smdp.Deploy(host, testOrder(eid))
	if err != nil {
		t.Fatal(err)
	}
	id, err := dep.Identity(eid)
	if err != nil {
		t.Fatal(err)
	}
	if id.Certificate.Subject.SerialNumber != eid {
		t.Fatalf("subject serial %q", id.Certificate.Subject.SerialNumber)
	}
	if _, err := smdp.NewCard(id); err != nil {
		t.Fatal(err)
	}
	swapped := id
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	swapped.Key = key
	if _, err := smdp.NewCard(swapped); err == nil {
		t.Fatal("accepted a key that does not match the certificate")
	}
	foreign, err := smdp.NewCI()
	if err != nil {
		t.Fatal(err)
	}
	untrusted := id
	untrusted.Roots = []*x509.Certificate{foreign.Certificate()}
	if _, err := smdp.NewCard(untrusted); !errors.Is(err, smdp.ErrUntrustedCertificate) {
		t.Fatalf("untrusted chain: %v", err)
	}
	if _, err := smdp.Deploy(host, testOrder(eid), testOrder(eid)); err == nil {
		t.Fatal("duplicate matching ID was accepted")
	}
}

func provisioned(t *testing.T, order smdp.Order) (*smdp.Deployment, *smdp.Card) {
	t.Helper()
	dep, err := smdp.Deploy(host, order)
	if err != nil {
		t.Fatal(err)
	}
	return dep, mustCard(t, dep, eid)
}

func mustCard(t *testing.T, dep *smdp.Deployment, id string) *smdp.Card {
	t.Helper()
	identity, err := dep.Identity(id)
	if err != nil {
		t.Fatal(err)
	}
	card, err := smdp.NewCard(identity)
	if err != nil {
		t.Fatal(err)
	}
	return card
}

func dial(t *testing.T, server *smdp.Server, card smdp.Peer, matchingID string) (smdp.Metadata, error) {
	t.Helper()
	left, right := link.Pipe(link.Params{})
	errc := make(chan error, 1)
	go func() {
		errc <- server.ServeConn(right)
	}()
	meta, err := smdp.Exchange(left, card, host, matchingID)
	srvErr := <-errc
	if err != nil {
		return meta, err
	}
	return meta, srvErr
}

func testOrder(bound string) smdp.Order {
	return smdp.Order{
		MatchingID: "match-1",
		ICCID:      iccid,
		IMSI:       imsi,
		BoundEID:   bound,
		MCCMNC:     "00101",
		SPN:        "MVNO",
		Class:      "shared",
		K:          bytes.Repeat([]byte{0x11}, 16),
		OPc:        bytes.Repeat([]byte{0x22}, 16),
	}
}

func assertNoKeyFields(t *testing.T, meta smdp.Metadata) {
	t.Helper()
	typ := reflect.TypeOf(meta)
	for i := 0; i < typ.NumField(); i++ {
		switch typ.Field(i).Name {
		case "K", "OPc", "IMSI":
			t.Fatalf("metadata field %s", typ.Field(i).Name)
		}
	}
}

type keep struct {
	*smdp.Card
	pkg smdp.Package
}

func (k *keep) Load(pkg smdp.Package) error {
	k.pkg = pkg
	return k.Card.Load(pkg)
}

type tamperSig struct{ *smdp.Card }

func (t tamperSig) AuthenticateServer(auth smdp.ServerAuth, matchingID string) (smdp.ClientAuth, error) {
	if len(auth.Signature) == 0 {
		return smdp.ClientAuth{}, smdp.ErrBadSignature
	}
	auth.Signature[len(auth.Signature)-1] ^= 0xff
	return t.Card.AuthenticateServer(auth, matchingID)
}

type flipEID struct{ *smdp.Card }

func (f *flipEID) AuthenticateServer(auth smdp.ServerAuth, matchingID string) (smdp.ClientAuth, error) {
	client, err := f.Card.AuthenticateServer(auth, matchingID)
	if err != nil {
		return client, err
	}
	client.EID = other
	return client, nil
}

type replay struct {
	*smdp.Card
	saved smdp.ClientAuth
	have  bool
}

func (r *replay) AuthenticateServer(auth smdp.ServerAuth, matchingID string) (smdp.ClientAuth, error) {
	if r.have {
		return r.saved, nil
	}
	client, err := r.Card.AuthenticateServer(auth, matchingID)
	if err != nil {
		return client, err
	}
	r.saved = client
	r.have = true
	return client, nil
}
