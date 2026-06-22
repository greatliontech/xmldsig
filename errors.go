package xmldsig

import "errors"

// Sentinel errors returned by verification. Verification failures are deliberately
// coarse-grained so as not to leak cryptographic detail (docs/spec/security.md §6).
var (
	// ErrSignatureInvalid indicates the SignatureValue did not verify under the key.
	ErrSignatureInvalid = errors.New("xmldsig: signature is invalid")
	// ErrDigestMismatch indicates a Reference's recomputed digest did not match its DigestValue.
	ErrDigestMismatch = errors.New("xmldsig: reference digest mismatch")
	// ErrAlgorithmNotAllowed indicates a declared algorithm is not on the verifier allowlist.
	ErrAlgorithmNotAllowed = errors.New("xmldsig: algorithm not allowed")
	// ErrSignedDataNotFound indicates a Reference's signed data could not be obtained or processed
	// (e.g. an unresolvable URI). Maps to EN 319 102-1 SIGNED_DATA_NOT_FOUND.
	ErrSignedDataNotFound = errors.New("xmldsig: signed data not found")
	// ErrNoSigningCertificate indicates the signing certificate could not be identified (no
	// certificate in KeyInfo and none supplied). Maps to EN 319 102-1 NO_SIGNING_CERTIFICATE_FOUND.
	ErrNoSigningCertificate = errors.New("xmldsig: signing certificate not found")
)
