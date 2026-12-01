package smdp

import "errors"

var (
	// ErrInvalidMatchingID means the SM-DP+ has no order for that matching ID.
	ErrInvalidMatchingID = errors.New("matching ID is not valid")

	// ErrEIDMismatch means the authenticated EID is not the one the order was bound to.
	ErrEIDMismatch = errors.New("EID does not match")

	// ErrNoProfile means the order has no profile to release.
	ErrNoProfile = errors.New("profile is not available")

	// ErrUntrustedCertificate means a certificate does not chain to a trusted GSMA CI.
	ErrUntrustedCertificate = errors.New("certificate is not trusted")

	// ErrBadSignature means a signed payload does not verify.
	ErrBadSignature = errors.New("signature is not valid")

	// ErrChallenge means a challenge or transaction does not match this session.
	ErrChallenge = errors.New("challenge does not match")

	// ErrAlreadyDownloaded means this matching ID already released its profile.
	ErrAlreadyDownloaded = errors.New("profile was already downloaded")

	// ErrNoIdentity means the eUICC has no certificate to authenticate with.
	ErrNoIdentity = errors.New("eUICC has no certificate")
)
