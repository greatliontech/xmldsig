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
)
