package xmldsig

import (
	"crypto/x509"
	"errors"

	"github.com/beevik/etree"
)

// Indication is the main status of the EN 319 102-1 signature validation process (§5.1.3). The
// zero value is Indeterminate, so an unpopulated report never reads as valid.
type Indication int

const (
	// Indeterminate (INDETERMINATE): the performed checks do not allow ascertaining the signature
	// to be Passed or Failed; the result may change with more information or at a later time.
	Indeterminate Indication = iota
	// Passed (TOTAL-PASSED): the cryptographic checks succeeded and all checks prescribed by the
	// signature validation policy passed.
	Passed
	// Failed (TOTAL-FAILED): the cryptographic checks failed, or the signing certificate was proven
	// invalid at signing time, or the signature is not processable by the cryptographic block.
	Failed
)

func (i Indication) String() string {
	switch i {
	case Passed:
		return "TOTAL-PASSED"
	case Failed:
		return "TOTAL-FAILED"
	default:
		return "INDETERMINATE"
	}
}

// SubIndication qualifies a non-Passed Indication (EN 319 102-1 §5.1.3 and the building-block
// outputs). Only the values reachable from the Basic Signature validation process (§5.3) are
// defined here; the Time / LTV / LTA processes add more in later sub-chunks.
type SubIndication int

const (
	NoSubIndication SubIndication = iota
	// FAILED sub-indications.
	FormatFailure    // the signature is not processable (§5.2.2)
	HashFailure      // a signed data object's digest does not match the signature (§5.2.7)
	SigCryptoFailure // the signature value did not verify under the signing key (§5.2.7)
	// INDETERMINATE sub-indications.
	SignedDataNotFound             // the signed data could not be obtained/processed (§5.2.7)
	NoSigningCertificateFound      // the signing certificate could not be identified (§5.2.3)
	NoCertificateChainFound        // no certificate chain to a trust anchor was found (§5.2.6)
	CertificateChainGeneralFailure // chain validation failed for an otherwise unclassified reason (§5.2.6)
	// SigConstraintsFailure: a signature-element / XAdES-profile constraint was not met (§5.2.8 SAV;
	// §5.2.2 NOTE assigns profile/level conformance here, not to Format Checking). This bucket
	// carries signature-WRAPPING defences (SignedProperties-not-covered, SigningCertificate binding,
	// QualifyingProperties/@Target mismatch) and, until the §5.5 layering, timestamp-imprint
	// mismatch. INDETERMINATE here is the spec-mandated outcome (TOTAL-FAILED is reserved for
	// cryptographic failure or a proven-invalid certificate, §5.1.3) — a relying application MUST
	// NOT treat it as transient/"retry later"; the signature is not acceptable as-is.
	SigConstraintsFailure         // a signature-element constraint was not met (§5.2.8)
	CryptoConstraintsFailureNoPOE // an algorithm is no longer acceptable and there is no proof it was used while still strong (§5.2.8)
)

func (s SubIndication) String() string {
	switch s {
	case FormatFailure:
		return "FORMAT_FAILURE"
	case HashFailure:
		return "HASH_FAILURE"
	case SigCryptoFailure:
		return "SIG_CRYPTO_FAILURE"
	case SignedDataNotFound:
		return "SIGNED_DATA_NOT_FOUND"
	case NoSigningCertificateFound:
		return "NO_SIGNING_CERTIFICATE_FOUND"
	case NoCertificateChainFound:
		return "NO_CERTIFICATE_CHAIN_FOUND"
	case CertificateChainGeneralFailure:
		return "CERTIFICATE_CHAIN_GENERAL_FAILURE"
	case SigConstraintsFailure:
		return "SIG_CONSTRAINTS_FAILURE"
	case CryptoConstraintsFailureNoPOE:
		return "CRYPTO_CONSTRAINTS_FAILURE_NO_POE"
	default:
		return ""
	}
}

// ValidationReport is the output of the EN 319 102-1 signature validation process (§5.1.3): the
// main Indication, a qualifying SubIndication, and supporting material.
type ValidationReport struct {
	Indication    Indication
	SubIndication SubIndication
	// XAdES is the underlying verified result when validation reached cryptographic success, else nil.
	XAdES *XAdESResult
	// Chain is the validated certificate chain (leaf first) when one was established.
	Chain []*x509.Certificate
	// Detail is a human-readable explanation. It never carries cryptographic secrets (the
	// underlying errors are deliberately coarse — see errors.go).
	Detail string
}

// ValidateSignature runs the EN 319 102-1 Basic Signature validation process (§5.3) over the XAdES
// signature sigEl: Format Checking (§5.2.2), Identification of the signing certificate (§5.2.3),
// X.509 Certificate Validation (§5.2.6), Cryptographic Verification (§5.2.7) and Signature
// Acceptance Validation (§5.2.8), composed via the existing VerifyXAdES path. It always returns a
// report; the Indication/SubIndication encode the outcome (validation failures are not Go errors).
//
// This is the Basic-Signature foundation. Scope note: it composes over VerifyXAdES, which also
// validates any SignatureTimeStamp / archive timestamp / embedded values the signature carries — so
// for a B-T+ signature a timestamp or value failure currently surfaces conservatively as
// INDETERMINATE (never a false PASS). The faithful Time/LTV/LTA processes (§5.5/§5.6) — proofs of
// existence from timestamps, revocation status, and the historical validation time they bring, with
// their own sub-indications — are layered on in later sub-chunks, where the Basic process becomes a
// pure building block. Here certificate validation is at the verifier's current time.
func (v *Verifier) ValidateSignature(doc *etree.Document, sigEl *etree.Element) *ValidationReport {
	// §5.2.2 Format Checking: the signature must parse into the (XAdES) AdES structure well enough
	// for the cryptographic block to process it.
	if _, err := ParseSignature(sigEl); err != nil {
		return &ValidationReport{Indication: Failed, SubIndication: FormatFailure, Detail: err.Error()}
	}
	if findQualifyingProperties(sigEl) == nil {
		return &ValidationReport{Indication: Failed, SubIndication: FormatFailure, Detail: "xmldsig: not a XAdES signature (no QualifyingProperties)"}
	}

	res, err := v.VerifyXAdES(doc, sigEl)
	if err == nil {
		rep := &ValidationReport{Indication: Passed, XAdES: res}
		if len(res.Chains) > 0 {
			rep.Chain = res.Chains[0]
		}
		return rep
	}
	ind, sub := classifyValidation(err)
	return &ValidationReport{Indication: ind, SubIndication: sub, Detail: err.Error()}
}

// classifyValidation maps a verification error to the EN 319 102-1 (Indication, SubIndication) of
// the Basic Signature validation process. Cryptographic outcomes are precise (via sentinels);
// everything that passed parsing but failed a XAdES/signature-element obligation defaults to the
// SAV constraint failure (§5.2.8).
func classifyValidation(err error) (Indication, SubIndication) {
	switch {
	case errors.Is(err, ErrDigestMismatch):
		return Failed, HashFailure // §5.2.7
	case errors.Is(err, ErrSignatureInvalid):
		return Failed, SigCryptoFailure // §5.2.7
	case errors.Is(err, ErrSignedDataNotFound):
		return Indeterminate, SignedDataNotFound // §5.2.7
	case errors.Is(err, ErrNoSigningCertificate):
		return Indeterminate, NoSigningCertificateFound // §5.2.3
	case errors.Is(err, ErrAlgorithmNotAllowed):
		// A disallowed algorithm is INDETERMINATE, not FAILED: without a proof of existence it
		// cannot be ruled out that the algorithm was still strong when the signature was made.
		return Indeterminate, CryptoConstraintsFailureNoPOE // §5.2.8
	}
	var unknownAuth x509.UnknownAuthorityError
	if errors.As(err, &unknownAuth) {
		return Indeterminate, NoCertificateChainFound // §5.2.6
	}
	var certInvalid x509.CertificateInvalidError
	if errors.As(err, &certInvalid) {
		return Indeterminate, CertificateChainGeneralFailure // §5.2.6
	}
	// Passed parsing but failed a signature-element / XAdES obligation (e.g. SignedProperties not
	// covered, SigningCertificate binding, Target mismatch).
	return Indeterminate, SigConstraintsFailure // §5.2.8
}
