package xmldsig

import "errors"

// Sentinel errors returned by verification. Verification failures are deliberately
// coarse-grained so as not to leak cryptographic detail (docs/specs/security.md §6).
var (
	// ErrSignatureInvalid indicates the SignatureValue did not verify under the key.
	ErrSignatureInvalid = errors.New("xmldsig: signature is invalid")
	// ErrDigestMismatch indicates a Reference's recomputed digest did not match its DigestValue.
	ErrDigestMismatch = errors.New("xmldsig: reference digest mismatch")
	// ErrAlgorithmNotAllowed indicates a declared algorithm is not on the verifier allowlist.
	ErrAlgorithmNotAllowed = errors.New("xmldsig: algorithm not allowed")
	// ErrSignedDataNotFound indicates a Reference's signed data could not be obtained — the URI did
	// not dereference. Maps to EN 319 102-1 SIGNED_DATA_NOT_FOUND.
	ErrSignedDataNotFound = errors.New("xmldsig: signed data not found")
	// ErrReferenceProcessing indicates a Reference's data WAS obtained but could not be processed into
	// the digest input — a permitted transform or the implicit canonicalization failed at runtime (as
	// opposed to the data being absent). Maps to EN 319 102-1 FORMAT_FAILURE, not SIGNED_DATA_NOT_FOUND.
	ErrReferenceProcessing = errors.New("xmldsig: reference processing failed")
	// ErrNoSigningCertificate indicates the signing certificate could not be identified (no
	// certificate in KeyInfo and none supplied). Maps to EN 319 102-1 NO_SIGNING_CERTIFICATE_FOUND.
	ErrNoSigningCertificate = errors.New("xmldsig: signing certificate not found")
	// ErrNoTrustRoots indicates that certificate-chain validation could not run because Verifier.Roots
	// is nil. Maps to EN 319 102-1 NO_CERTIFICATE_CHAIN_FOUND.
	ErrNoTrustRoots = errors.New("xmldsig: no trust roots configured; KeyInfo certificate cannot be trusted")
	// ErrAlgorithmSunset indicates a signature/digest algorithm was used at or after its configured
	// reliability sunset (Policy.AlgorithmExpiry), or is not on the allow-list. Maps to EN 319 102-1
	// CRYPTO_CONSTRAINTS_FAILURE_NO_POE — time-relative, so it recovers in the §5.5/§5.6 processes when
	// the signature is proven to predate the sunset.
	ErrAlgorithmSunset = errors.New("xmldsig: algorithm past its reliability sunset")

	// ErrTimestampBeforeIssuance indicates a validated SignatureTimeStamp proves the signature existed
	// before the signing certificate's notBefore — the signature provably predates its own certificate
	// (EN 319 132-1 Annex G.2.2). It is a definitive forgery/backdating indicator, so it maps to
	// EN 319 102-1 FAILED/NOT_YET_VALID (§5.5.4 step 4a), not the generic SIG_CONSTRAINTS_FAILURE.
	ErrTimestampBeforeIssuance = errors.New("xmldsig: SignatureTimeStamp precedes the signing certificate's validity")
)
