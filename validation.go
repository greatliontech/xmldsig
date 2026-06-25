package xmldsig

import (
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/beevik/etree"
	"golang.org/x/crypto/ocsp"
)

// parseSigningTime reads the signature's signed xades:SigningTime (SignedProperties /
// SignedSignatureProperties / SigningTime), independently of a full XAdES verification.
func parseSigningTime(sigEl *etree.Element) (time.Time, bool) {
	ssp := xadesChild(xadesChild(xadesChild(findQualifyingProperties(sigEl), "SignedProperties"), "SignedSignatureProperties"), "SigningTime")
	if ssp == nil {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(ssp.Text()))
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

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
	OutOfBoundsNoPOE               // validation time is outside the signing certificate's validity, no proof it was once within (§5.2.6 step 7)
	RevokedNoPOE                   // the signing certificate is revoked, no proof the signature predates revocation (§5.2.6 step 4-b)
	RevokedCANoPOE                 // a CA certificate in the chain is revoked (§5.2.6 step 4-d)
	TryLater                       // revocation status could not be established freshly; retry with fresher data (§5.2.6 step 4-a/4-c)
	// SigConstraintsFailure: a signature-element / XAdES-profile constraint was not met (§5.2.8 SAV;
	// §5.2.2 NOTE assigns profile/level conformance here, not to Format Checking). This bucket
	// carries signature-WRAPPING defences (SignedProperties-not-covered, SigningCertificate binding,
	// QualifyingProperties/@Target mismatch) and, until the §5.5 layering, timestamp-imprint
	// mismatch. INDETERMINATE here is the spec-mandated outcome (TOTAL-FAILED is reserved for
	// cryptographic failure or a proven-invalid certificate, §5.1.3) — a relying application MUST
	// NOT treat it as transient/"retry later"; the signature is not acceptable as-is.
	SigConstraintsFailure         // a signature-element constraint was not met (§5.2.8)
	CryptoConstraintsFailureNoPOE // an algorithm is no longer acceptable and there is no proof it was used while still strong (§5.2.8)
	// §5.6 (LTA) sub-indications.
	NotYetValid                // best-signature-time is before the signing certificate's notBefore (§5.6.2.4 step 3) — FAILED
	RevocationOutOfBoundsNoPOE // no POE places the signing certificate's issuer within its validity when the revocation data was used (§5.6.2.4 step 1)
	// OutOfBoundsNotRevoked: the validation time is outside the signing certificate's validity, but the
	// certificate is KNOWN not to have been revoked (fresh revocation data confirms a good status,
	// §5.2.6 step 7 / NOTE 8). Distinct from OUT_OF_BOUNDS_NO_POE (revocation status unknown): a proof
	// the signature predates the expiry can recover it (§5.5 step 4)d) / §5.6).
	OutOfBoundsNotRevoked
	// TimestampOrderFailure: a SignatureTimeStamp is not posterior to a content (data-object) timestamp,
	// so the timestamps are temporally incoherent (§5.5.4 step 4)e), RFC 3161 §2.4.2 ordering).
	TimestampOrderFailure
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
	case OutOfBoundsNoPOE:
		return "OUT_OF_BOUNDS_NO_POE"
	case RevokedNoPOE:
		return "REVOKED_NO_POE"
	case RevokedCANoPOE:
		return "REVOKED_CA_NO_POE"
	case TryLater:
		return "TRY_LATER"
	case SigConstraintsFailure:
		return "SIG_CONSTRAINTS_FAILURE"
	case CryptoConstraintsFailureNoPOE:
		return "CRYPTO_CONSTRAINTS_FAILURE_NO_POE"
	case NotYetValid:
		return "NOT_YET_VALID"
	case RevocationOutOfBoundsNoPOE:
		return "REVOCATION_OUT_OF_BOUNDS_NO_POE"
	case OutOfBoundsNotRevoked:
		return "OUT_OF_BOUNDS_NOT_REVOKED"
	case TimestampOrderFailure:
		return "TIMESTAMP_ORDER_FAILURE"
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
	// BestSignatureTime is the earliest time the signature is proven to have existed (EN 319 102-1
	// §5.5.3 / §5.5.4): the earliest trusted SignatureTimeStamp generation time, else the current
	// time. Set only by the §5.5 process (Validate with ProcessWithTime); HasBestSignatureTime reports
	// whether it was populated.
	BestSignatureTime    time.Time
	HasBestSignatureTime bool
	// Detail is a human-readable explanation. It never carries cryptographic secrets (the
	// underlying errors are deliberately coarse — see errors.go).
	Detail string
}

// ValidationProcess selects which EN 319 102-1 signature validation process Validate runs. The
// processes nest, each building on the previous: Basic (§5.3) ⊂ WithTime (§5.5) ⊂ Archival (§5.6).
type ValidationProcess int

const (
	// ProcessBasic runs the §5.3 Basic Signature validation process: Format Checking (§5.2.2),
	// signing-certificate identification (§5.2.3), X.509 Certificate Validation (§5.2.6),
	// Cryptographic Verification (§5.2.7) and Signature Acceptance Validation (§5.2.8), with
	// certificate validation at the verifier's current time. The zero value.
	ProcessBasic ValidationProcess = iota
	// ProcessWithTime runs the §5.5 process for Signatures with Time and Signatures with Long-Term
	// Validation Material: it starts from the Basic result and uses best-signature-time — the earliest
	// time the signature is proven to have existed, from trusted SignatureTimeStamp tokens — to recover
	// the revocation / expiry / crypto-sunset INDETERMINATE outcomes a proof of existence resolves.
	ProcessWithTime
	// ProcessArchival runs the §5.6 process for Signatures providing Long Term Availability and
	// Integrity of Validation Material: it starts from the §5.5 result and, with the proof-of-existence
	// set accumulated from TSA-trusted archive timestamps, runs past signature validation.
	ProcessArchival
)

// Validate runs the selected EN 319 102-1 signature validation process over the XAdES signature
// sigEl in doc, returning a ValidationReport whose Indication/SubIndication encode the outcome —
// validation failures are reported in the status, not as Go errors (the three-valued
// PASSED/FAILED/INDETERMINATE model is why Validate* return a report while Verify* return an error).
// Each process starts from the previous one's result (see ValidationProcess): a higher process can
// RECOVER the recoverable INDETERMINATE outcomes of a lower one (a revocation/expiry/crypto-sunset the
// signature is proven to predate), but it also applies the additional acceptance checks its tier
// mandates (e.g. time-stamp delay and timestamp coherence in §5.5), so it is not a pure refinement —
// a higher process may report INDETERMINATE where the Basic process PASSED.
func (v *Verifier) Validate(doc *etree.Document, sigEl *etree.Element, process ValidationProcess) *ValidationReport {
	switch process {
	case ProcessBasic:
		return v.validateBasic(doc, sigEl)
	case ProcessWithTime:
		return v.validateWithTime(doc, sigEl)
	case ProcessArchival:
		return v.validateArchival(doc, sigEl)
	default:
		return &ValidationReport{Indication: Indeterminate, Detail: fmt.Sprintf("xmldsig: unknown validation process %d", int(process))}
	}
}

// validateBasic runs the EN 319 102-1 Basic Signature validation process (§5.3) over the XAdES
// signature sigEl: Format Checking (§5.2.2), signing-certificate identification (§5.2.3), X.509
// Certificate Validation (§5.2.6), Cryptographic Verification (§5.2.7) and Signature Acceptance
// Validation (§5.2.8), composed over VerifyXAdES. It always returns a report; the
// Indication/SubIndication encode the outcome (validation failures are not Go errors).
//
// It composes over VerifyXAdES, which also validates any SignatureTimeStamp / archive timestamp /
// embedded values the signature carries — so for a B-T+ signature a timestamp or value failure
// surfaces conservatively as INDETERMINATE (never a false PASS); the §5.5/§5.6 processes
// (validateWithTime, validateArchival) recover those with proofs of existence. Certificate
// validation here is at the verifier's current time. It is the building block behind
// Validate(…, ProcessBasic).
func (v *Verifier) validateBasic(doc *etree.Document, sigEl *etree.Element) *ValidationReport {
	if err := checkVerificationDocument(doc); err != nil {
		return &ValidationReport{Indication: Failed, SubIndication: FormatFailure, Detail: err.Error()}
	}
	// §5.2.2 Format Checking: the signature must parse into the (XAdES) AdES structure well enough
	// for the cryptographic block to process it.
	sig, err := ParseSignature(sigEl)
	if err != nil {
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
		// §5.2.6 step 4: revocation status of the validated chain, at the verifier's current time
		// (the Basic process; the §5.5 process re-checks at best-signature-time).
		if sub := v.checkChainRevocation(res, v.now()); sub != NoSubIndication {
			rep.Indication, rep.SubIndication = Indeterminate, sub
		}
		// §5.2.8 Signature Acceptance Validation (cryptographic constraints): an allow-listed algorithm
		// used at or after its configured reliability sunset is INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE_
		// NO_POE — recoverable by the §5.5/§5.6 processes when the signature predates the sunset.
		if rep.Indication == Passed {
			if err := v.checkCryptoConstraintsAt(sigEl, res.Signature.SignedInfo, v.now()); err != nil {
				rep.Indication, rep.SubIndication, rep.Detail = Indeterminate, CryptoConstraintsFailureNoPOE, err.Error()
			}
		}
		v.applyBaselineSAV(rep, sigEl)
		return rep
	}
	ind, sub := classifyValidation(err, signingLeaf(sig))
	// §5.2.6 step 7: an expired signing certificate is OUT_OF_BOUNDS_NOT_REVOKED when it is KNOWN not
	// to have been revoked (fresh revocation data confirms a good status), and REVOKED_NO_POE when the
	// revocation data shows it revoked (revocation dominates the expiry, step 4-b). Otherwise (status
	// unknown) it stays OUT_OF_BOUNDS_NO_POE.
	if sub == OutOfBoundsNoPOE {
		sub = v.refineExpiredLeaf(doc, sigEl, sig, signingLeaf(sig))
	}
	return &ValidationReport{Indication: ind, SubIndication: sub, Detail: err.Error()}
}

// refineExpiredLeaf distinguishes the §5.2.6-step-7 expiry sub-indications for a signing certificate
// that x509 chain validation rejected as expired: REVOKED_NO_POE if authenticated revocation data
// shows it revoked, OUT_OF_BOUNDS_NOT_REVOKED if such data confirms a fresh good status, else
// OUT_OF_BOUNDS_NO_POE (status unknown). It rebuilds the chain at a date within the certificate's
// validity (the expiry is exactly why the current-time chain build failed) and reuses the time-aware
// revocation check at the verifier's current time.
func (v *Verifier) refineExpiredLeaf(doc *etree.Document, sigEl *etree.Element, sig *Signature, leaf *x509.Certificate) SubIndication {
	if leaf == nil {
		return OutOfBoundsNoPOE
	}
	union, crls, ocsps := v.signatureValidationMaterial(sig, sigEl)
	chain, ok := v.buildPastChain(leaf, union)
	if !ok || len(chain) < 2 {
		return OutOfBoundsNoPOE
	}
	issuer := chain[1]
	switch certRevocationStatus(leaf, issuer, crls, ocsps, v.now()) {
	case revRevoked:
		return RevokedNoPOE
	case revGood:
		// §5.2.6 step 8: the revocation data's issuer certificate must itself be valid at the
		// validation time; otherwise the "not revoked" assertion rests on a certificate whose key
		// could be out of its owner's control — REVOCATION_OUT_OF_BOUNDS_NO_POE.
		if now := v.now(); now.Before(issuer.NotBefore) || now.After(issuer.NotAfter) {
			return RevocationOutOfBoundsNoPOE
		}
		return OutOfBoundsNotRevoked
	default:
		return OutOfBoundsNoPOE
	}
}

// applyBaselineSAV runs the §5.2.8 Signature Acceptance Validation baseline-level constraint (a
// configured Verifier.RequireBaseline): a PASSED signature that does not conform to the required
// B-B/B-T/B-LT/B-LTA structure becomes INDETERMINATE/SIG_CONSTRAINTS_FAILURE. It is applied to every
// PASSED outcome — including one the §5.5/§5.6 processes recovered — so a recovery cannot reach PASSED
// while skipping a configured baseline constraint (the constraint is time-independent). Idempotent.
func (v *Verifier) applyBaselineSAV(rep *ValidationReport, sigEl *etree.Element) {
	if rep.Indication == Passed && v.RequireBaseline != nil {
		if err := CheckBaseline(sigEl, *v.RequireBaseline); err != nil {
			rep.Indication, rep.SubIndication, rep.Detail = Indeterminate, SigConstraintsFailure, err.Error()
		}
	}
}

// It re-applies the §5.2.8 algorithm-suitability check — allow-list AND reliability sunset
// (Policy.AlgorithmExpiry) — at time t. For the SignedInfo algorithms it iterates the SAME
// signedInfoAlgorithms enumeration the Basic gate (checkAlgorithms) uses, so it can never police a
// narrower set than the gate: that single source of truth is what prevents the recover-without-
// verification drift (a forbidden c14n/transform makes the gate fail before verifyValue ever runs, so
// the recovery must re-reject it rather than clear it to PASSED). It also re-checks the XAdES
// SigningCertificate CertDigest method, which checkSigningCertificateBinding holds to the digest
// allow-list. An off-allow-list algorithm of any class therefore never clears here (it was never
// reliable, so no POE recovers it); a genuine sunset (an allowed algorithm past its expiry) clears
// once t predates the sunset.
//
// Every algorithm checked lives in signed content (SignedInfo, or SignedProperties for the
// CertDigest), so the single signature-value POE (best-signature-time / poe.sig) is a valid POE for
// all of them (§5.5.4 step 4)c; §5.6.2.4 step 4). If this ever grows to cover material NOT signed by
// the signature value, the recovery must take a per-material POE instead.
func (v *Verifier) checkCryptoConstraintsAt(sigEl *etree.Element, si *SignedInfo, t time.Time) error {
	if si == nil {
		return nil
	}
	p := v.policy()
	check := func(alg AlgorithmID, allowed map[AlgorithmID]bool) error {
		if !allowed[alg] {
			return fmt.Errorf("%w: %q is not an allowed algorithm", ErrAlgorithmSunset, alg)
		}
		if sunset, ok := p.AlgorithmExpiry[alg]; ok && !t.Before(sunset) {
			return fmt.Errorf("%w: %q reliable only until %s (validating at %s)", ErrAlgorithmSunset, alg, sunset.Format(time.RFC3339), t.Format(time.RFC3339))
		}
		return nil
	}
	for _, a := range signedInfoAlgorithms(si, p) {
		if err := check(a.alg, a.allowed); err != nil {
			return err
		}
	}
	if method, ok := signingCertDigestMethod(sigEl); ok {
		if err := check(method, p.Digest); err != nil {
			return err
		}
	}
	return nil
}

// signingCertDigestMethod returns the digest algorithm of the signature's SigningCertificate(V2)
// CertDigest, when present. ok is false for a non-XAdES signature (no such property to re-check).
func signingCertDigestMethod(sigEl *etree.Element) (AlgorithmID, bool) {
	ssp := xadesChild(xadesChild(findQualifyingProperties(sigEl), "SignedProperties"), "SignedSignatureProperties")
	sc := xadesChild(ssp, "SigningCertificateV2")
	if sc == nil {
		sc = xadesChild(ssp, "SigningCertificate")
	}
	cd := xadesChild(xadesChild(sc, "Cert"), "CertDigest")
	if cd == nil {
		return "", false
	}
	dm := childElem(cd, NamespaceDS, elemDigestMethod)
	if dm == nil {
		return "", false
	}
	return AlgorithmID(dm.SelectAttrValue(attrAlgorithm, "")), true
}

// signatureValidationMaterial assembles the certificate union (KeyInfo ∪ CertificateValues ∪
// TimeStampValidationData certs) and revocation data (RevocationValues ∪ TimeStampValidationData ∪ the
// verifier-supplied CRLs/OCSP) carried by or configured for the signature — the material the X.509
// validation building block draws on (EN 319 102-1 §5.2.6 "Other Certificates" + Certificate
// Validation Data), without the POE machinery.
func (v *Verifier) signatureValidationMaterial(sig *Signature, sigEl *etree.Element) ([]*x509.Certificate, []*x509.RevocationList, []*ocsp.Response) {
	union := append([]*x509.Certificate(nil), keyInfoCertificates(sig.KeyInfo)...)
	if cv, err := certificateValueUnion(sigEl); err == nil {
		union = append(union, cv...)
	}
	crls := append([]*x509.RevocationList(nil), v.CRLs...)
	ocsps := append([]*ocsp.Response(nil), v.OCSPResponses...)
	if usp := xadesChild(xadesChild(findQualifyingProperties(sigEl), "UnsignedProperties"), "UnsignedSignatureProperties"); usp != nil {
		if ec, eo, err := parseRevocationValues(usp); err == nil {
			crls, ocsps = append(crls, ec...), append(ocsps, eo...)
		}
		if tsvd, err := parseTimeStampValidationData(usp); err == nil {
			for _, t := range tsvd {
				union = append(union, t.Certificates...)
				crls, ocsps = append(crls, t.CRLs...), append(ocsps, t.OCSPs...)
			}
		}
	}
	return union, crls, ocsps
}

// validateWithTime runs the EN 319 102-1 §5.5 validation process for Signatures with Time and
// Signatures with Long-Term Validation Material. It starts from the Basic Signature result
// (validateBasic, §5.3 = step 2) and, for the recoverable INDETERMINATE outcomes, uses
// best-signature-time — the earliest time the signature is *proven* to have existed, established by
// the signature's trusted SignatureTimeStamp tokens — to re-judge the certificate's revocation
// status: a revocation (or suspension) effective only AFTER best-signature-time did not apply when
// the signature is proven to have existed, so the outcome recovers to TOTAL-PASSED (§5.5.4 step 4)a)
// for REVOKED_*; steps 6/7 for TRY_LATER). It never turns a TOTAL-FAILED, or a non-recoverable
// INDETERMINATE, into TOTAL-PASSED, and it recovers only when a TSA-trusted timestamp moves
// best-signature-time before the disqualifying event.
//
// Scope: the §5.5.4 steps have landed — best-signature-time recovery of REVOKED_*/OUT_OF_BOUNDS_*/
// CRYPTO_CONSTRAINTS (step 4), timestamp coherence (step 4)e), time-stamp delay (step 5), and the
// post-recovery SAV re-run (steps 8-10, applyPostRecoverySAV, including the baseline constraint via
// applyBaselineSAV — TestBaselineSAVEnforcedOnRecovery). A backdated SignatureTimeStamp
// (best-signature-time before the signing certificate's notBefore) yields FAILED/NOT_YET_VALID via
// VerifyXAdES's Annex-G.2.2 check (ErrTimestampBeforeIssuance, classifyValidation).
func (v *Verifier) validateWithTime(doc *etree.Document, sigEl *etree.Element) *ValidationReport {
	rep := v.validateBasic(doc, sigEl)
	// §5.5.4 step 2: only the outcomes a proof of existence can improve are processed further. A
	// revoked or suspended certificate can recover if the signing is proven to predate the event;
	// everything else (TOTAL-FAILED, PASSED, the other INDETERMINATE sub-indications) is returned as
	// the Basic process reported it.
	recoverable := rep.Indication == Indeterminate &&
		(rep.SubIndication == RevokedNoPOE || rep.SubIndication == RevokedCANoPOE || rep.SubIndication == TryLater)
	// §5.5.4 step 4)d): OUT_OF_BOUNDS_NOT_REVOKED — the signing certificate has expired but is known
	// not to have been revoked — recovers on the validity window alone (no revocation re-check; the
	// "not revoked" status already holds and revocation is monotone).
	oobRecoverable := rep.Indication == Indeterminate && rep.SubIndication == OutOfBoundsNotRevoked
	// §5.5.4 step 4)c): CRYPTO_CONSTRAINTS_FAILURE_NO_POE recovers if the algorithm(s) were still
	// reliable at best-signature-time.
	cryptoRecoverable := rep.Indication == Indeterminate && rep.SubIndication == CryptoConstraintsFailureNoPOE
	if rep.Indication != Passed && !recoverable && !oobRecoverable && !cryptoRecoverable {
		return rep
	}

	// §5.5.4 steps 1, 3: best-signature-time is the earliest trusted SignatureTimeStamp generation
	// time, or current time when none is trusted.
	bst := v.bestSignatureTime(doc, sigEl)
	rep.BestSignatureTime, rep.HasBestSignatureTime = bst, true

	// §5.5.4 step 4)a) / 6 / 7: re-judge the chain's revocation status at best-signature-time. With
	// the time-aware revocation check (17c.1), a revocation/suspension effective only after
	// best-signature-time no longer applies, so the chain clears. When it clears, recovery is to
	// TOTAL-PASSED: the signing certificate was within its validity window at best-signature-time
	// (VerifyXAdES's Annex G.2.2 check already required every trusted SignatureTimeStamp to fall
	// within it, and best-signature-time is one of those times, or current time at which the Basic
	// process validated the chain), so the NOT_YET_VALID / OUT_OF_BOUNDS sub-cases are upstream-
	// excluded here (see the scope note).
	if recoverable && rep.XAdES != nil && v.checkChainRevocation(rep.XAdES, bst) == NoSubIndication {
		rep.Indication, rep.SubIndication = Passed, NoSubIndication
	}
	// §5.5.4 step 4)d): for OUT_OF_BOUNDS_NOT_REVOKED the recovery turns on whether the signature is
	// proven (best-signature-time) to have existed within the signing certificate's validity:
	// before notBefore → FAILED/NOT_YET_VALID (step 4)d)a); within validity → recover; after expiry →
	// no recovery (step 4)d)c). rep.XAdES is nil here (the Basic process's chain build failed on the
	// expiry), so the signing leaf comes from the parsed KeyInfo.
	if oobRecoverable {
		if sig, err := ParseSignature(sigEl); err == nil {
			if leaf := signingLeaf(sig); leaf != nil {
				switch {
				case bst.Before(leaf.NotBefore):
					rep.Indication, rep.SubIndication = Failed, NotYetValid
				case !bst.After(leaf.NotAfter):
					rep.Indication, rep.SubIndication = Passed, NoSubIndication
				}
			}
		}
	}
	// §5.5.4 step 4)c: recover CRYPTO_CONSTRAINTS_FAILURE_NO_POE when every algorithm was still reliable
	// at best-signature-time (re-running the constraints check at that time; an off-allow-list algorithm
	// has no sunset and so never clears).
	if cryptoRecoverable {
		if sig, err := ParseSignature(sigEl); err == nil && v.checkCryptoConstraintsAt(sigEl, sig.SignedInfo, bst) == nil {
			rep.Indication, rep.SubIndication = Passed, NoSubIndication
		}
	}
	// §5.5.4 step 4)e: timestamp coherence — a SignatureTimeStamp must be posterior to any content
	// (data-object) timestamp (RFC 3161 §2.4.2 ordering). Only reachable with content timestamps, whose
	// validated times are on the Basic result.
	if rep.Indication == Passed && rep.XAdES != nil && !timestampsCoherent(rep.XAdES) {
		rep.Indication, rep.SubIndication, rep.Detail = Indeterminate, TimestampOrderFailure, "xmldsig: a SignatureTimeStamp predates a data-object timestamp"
	}
	// §5.5.4 steps 5, 8: the post-recovery SAV — time-stamp delay and the baseline constraint.
	v.applyPostRecoverySAV(rep, sigEl, bst)
	return rep
}

// timestampsCoherent reports whether every SignatureTimeStamp is at or after every content
// (data-object) timestamp — the §5.5.4-step-4)e temporal-coherence requirement.
func timestampsCoherent(res *XAdESResult) bool {
	for _, sigTS := range res.SignatureTimeStamps {
		for _, contentTS := range res.DataObjectTimeStamps {
			if sigTS.Time.Before(contentTS.Time) {
				return false
			}
		}
	}
	return true
}

// applyPostRecoverySAV applies the §5.5.4-step-5 / §5.6.3-step-8 time-stamp-delay check (best-
// signature-time within Policy.TimeStampDelay after the claimed SigningTime) and the §5.5.4-step-8 /
// §5.6.3-steps-9-10 baseline SAV to a PASSED outcome of the §5.5/§5.6 processes, so neither a recovery
// nor an already-passed signature reaches TOTAL-PASSED while skipping a configured time-independent
// SAV constraint. bst is the best-signature-time (§5.5) or earliest signature-value POE (§5.6).
func (v *Verifier) applyPostRecoverySAV(rep *ValidationReport, sigEl *etree.Element, bst time.Time) {
	// §5.5.4 step 5 / §5.6.3 step 8: the time-stamp-delay check applies only when the signature CONTAINS
	// a SignatureTimeStamp token AND the constraints specify a delay (so a B-B signature is not failed by
	// a configured delay it cannot be subject to). When it does apply:
	//   a) no SigningTime present → INDETERMINATE/SIG_CONSTRAINTS_FAILURE (the delay cannot be checked);
	//   b) SigningTime present → require best-signature-time within the delay after the claimed time.
	if rep.Indication == Passed {
		if d := v.policy().TimeStampDelay; d > 0 && hasSignatureTimeStamp(sigEl) {
			switch st, ok := parseSigningTime(sigEl); {
			case !ok:
				rep.Indication, rep.SubIndication, rep.Detail = Indeterminate, SigConstraintsFailure, "xmldsig: time-stamp delay configured but the signature has no SigningTime"
			case !bst.Before(st.Add(d)):
				rep.Indication, rep.SubIndication, rep.Detail = Indeterminate, SigConstraintsFailure, "xmldsig: best-signature-time exceeds the configured time-stamp delay after SigningTime"
			}
		}
	}
	v.applyBaselineSAV(rep, sigEl)
}

// hasSignatureTimeStamp reports whether the signature carries at least one SignatureTimeStamp unsigned
// property (the §5.5.4-step-5 / §5.6.3-step-8 precondition for the time-stamp-delay constraint).
func hasSignatureTimeStamp(sigEl *etree.Element) bool {
	usp := xadesChild(xadesChild(findQualifyingProperties(sigEl), "UnsignedProperties"), "UnsignedSignatureProperties")
	return usp != nil && len(xadesChildren(usp, "SignatureTimeStamp")) > 0
}

// bestSignatureTime returns the earliest generation time among the signature's trusted
// SignatureTimeStamp tokens (EN 319 102-1 §5.5.4 steps 1, 3), or the current time when none is
// trusted. The tokens are validated independently of the signing certificate's chain — a timestamp's
// trust derives from the TSA, not the signer — so a best-signature-time is available even when the
// signing chain has expired or been revoked. A timestamp can only LOWER best-signature-time below the
// current time (step 3b); a future-dated token never raises it. Without configured TSA trust anchors
// no timestamp is a trusted proof of existence (§5.4), so the current time is returned unchanged.
func (v *Verifier) bestSignatureTime(doc *etree.Document, sigEl *etree.Element) time.Time {
	best := v.now()
	if v.TSARoots == nil {
		return best
	}
	sig, err := ParseSignature(sigEl)
	if err != nil {
		return best
	}
	usp := xadesChild(xadesChild(findQualifyingProperties(sigEl), "UnsignedProperties"), "UnsignedSignatureProperties")
	if usp == nil {
		return best
	}
	material, err := v.timestampValidationMaterial(sigEl)
	if err != nil {
		return best
	}
	pol := v.policy()
	for _, tsEl := range xadesChildren(usp, "SignatureTimeStamp") {
		c14n, prefixes, err := timestampC14N(tsEl, pol)
		if err != nil {
			continue // forbidden timestamp canonicalization — token removed from the set
		}
		input, err := signatureTimeStampInput(doc, sig, c14n, prefixes)
		if err != nil {
			continue // §5.5.4 step 3a: imprint cannot be computed — token removed from the set
		}
		info, err := verifyTimeStampToken(tsEl, input, pol, v.TSARoots, material)
		if err != nil {
			continue // §5.5.4 step 3b: token does not validate — removed from the set
		}
		if info.Time.Before(best) {
			best = info.Time
		}
	}
	return best
}

// signingLeaf returns the leaf certificate the signature presents (the first KeyInfo X509
// certificate), or nil. Used to decide whether an x509 "expired" error is about the signing
// certificate (OUT_OF_BOUNDS, §5.2.6 step 7) or another certificate in the chain.
func signingLeaf(sig *Signature) *x509.Certificate {
	if sig == nil || sig.KeyInfo == nil {
		return nil
	}
	if certs := keyInfoCertificates(sig.KeyInfo); len(certs) > 0 {
		return certs[0]
	}
	return nil
}

// classifyValidation maps a verification error to the EN 319 102-1 (Indication, SubIndication) of
// the Basic Signature validation process. Cryptographic outcomes are precise (via sentinels);
// everything that passed parsing but failed a XAdES/signature-element obligation defaults to the
// SAV constraint failure (§5.2.8).
func classifyValidation(err error, leaf *x509.Certificate) (Indication, SubIndication) {
	switch {
	case errors.Is(err, ErrDigestMismatch):
		return Failed, HashFailure // §5.2.7
	case errors.Is(err, ErrSignatureInvalid):
		return Failed, SigCryptoFailure // §5.2.7
	case errors.Is(err, ErrSignedDataNotFound):
		return Indeterminate, SignedDataNotFound // §5.2.7
	case errors.Is(err, ErrReferenceProcessing):
		// A permitted transform / canonicalization failed at runtime over data that WAS obtained — a
		// format problem, not absent data (§5.2.2). INDETERMINATE: nothing was proven forged.
		return Indeterminate, FormatFailure
	case errors.Is(err, ErrNoSigningCertificate):
		return Indeterminate, NoSigningCertificateFound // §5.2.3
	case errors.Is(err, ErrAlgorithmNotAllowed):
		// A disallowed or unsuitable algorithm is a §5.2.8 cryptographic-constraints failure —
		// INDETERMINATE, not FAILED. The §5.5/§5.6 processes re-apply the constraints at
		// best-signature-time / a POE (checkCryptoConstraintsAt): a genuine reliability sunset proven to
		// predate the sunset recovers, while an algorithm merely off the allow-list does NOT (it was
		// never reliable). The re-check iterates the same signedInfoAlgorithms set as the Basic gate, so
		// it can never be narrower than the gate — an off-allow-list algorithm cannot slip through it.
		return Indeterminate, CryptoConstraintsFailureNoPOE // §5.2.8
	case errors.Is(err, ErrTimestampBeforeIssuance):
		// A validated SignatureTimeStamp proves the signature existed before the signing certificate's
		// notBefore — the signature provably predates its own certificate (§5.5.4 step 4a).
		return Failed, NotYetValid
	}
	var unknownAuth x509.UnknownAuthorityError
	if errors.As(err, &unknownAuth) {
		return Indeterminate, NoCertificateChainFound // §5.2.6
	}
	var certInvalid x509.CertificateInvalidError
	if errors.As(err, &certInvalid) {
		// §5.2.6 step 7's OUT_OF_BOUNDS is specifically the SIGNING certificate's validity range; an
		// expired intermediate/root is an ordinary chain failure (step e). At Basic-signature time
		// (no POE) the signing-cert case is OUT_OF_BOUNDS_NO_POE; a B-T+ timestamp can later move the
		// validation time within the validity window (the §5.5 process, 17c).
		if certInvalid.Reason == x509.Expired && leaf != nil && certInvalid.Cert != nil && certInvalid.Cert.Equal(leaf) {
			return Indeterminate, OutOfBoundsNoPOE
		}
		return Indeterminate, CertificateChainGeneralFailure // §5.2.6
	}
	// Passed parsing but failed a signature-element / XAdES obligation (e.g. SignedProperties not
	// covered, SigningCertificate binding, Target mismatch).
	return Indeterminate, SigConstraintsFailure // §5.2.8
}
