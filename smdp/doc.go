// Package smdp is the subscription manager that prepares a profile for one eUICC.
//
// The LPA and the SM-DP+ authenticate with certificates that chain to a GSMA CI.
// The eUICC certificate carries the EID in its subject serial number. The profile
// package is encrypted to that card. The LPA sees the profile metadata, not the
// subscriber key.
//
// Signed payloads are the SGP.22 field list as a fixed concatenation: a domain
// separator, a version byte, and uint16 length-prefixed strings. They are not DER,
// and they are not a byte-for-byte SGP.22 encoding.
package smdp
