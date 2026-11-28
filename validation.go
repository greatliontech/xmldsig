package xmldsig

import (
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/beevik/etree"
	"golang.org/x/crypto/ocsp"
)

// parseSigningTime reads the signature's signed xades:SigningTime (SignedProperties /
// SignedSignatureProperties / SigningTime), independently of a full XAdES verification.
func parseSigningTime(sigEl *etree.Element) (time.Time, bool) {
	return parseSigningTimeOpts(sigEl, false)
}

func parseSigningTimeOpts(sigEl *etree.Element, allowLegacy bool) (time.Time, bool) {
	stEl := xadesChildOpts(xadesChildOpts(xadesChildOpts(findQualifyingPropertiesOpts(sigEl, allowLegacy), "SignedProperties", allowLegacy), "SignedSignatureProperties", allowLegacy), "SigningTime", allowLegacy)
	if stEl == nil {
		return time.Time{}, false
	}
	stText, err := simpleElementText(stEl)
	if err != nil {
		return time.Time{}, false
	}
	t, err := parseXSDDateTime(stText)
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
// outputs), across the Basic (§5.3), Time/LTV (§5.5) and Archival (§5.6) validation processes.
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
	// QualifyingProperties/@Target mismatch) and timestamp-imprint mismatch. INDETERMINATE here is
	// the spec-mandated outcome (TOTAL-FAILED is reserved for cryptographic failure or a
	// proven-invalid certificate, §5.1.3) — a relying application MUST NOT treat it as
	// transient/"retry later"; the signature is not acceptable as-is.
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
	// SigningCert is the certificate that verified SignedInfo and satisfied XAdES signing-certificate
	// binding whenever cryptographic + XAdES structural invariants succeeded — including when X.509
	// CA chain building or TSA chain trust is Indeterminate. Nil when cryptographic or XAdES
	// structural checks failed (or when verified via KeyFunc/TrustedKeys without a certificate).
	SigningCert *x509.Certificate
	// XAdES holds the cryptographically and structurally verified XAdES result (including
	// DataReferences() and ValidatedReference.DigestInput) whenever all digest, signature, key-
	// strength, algorithm-policy, XAdES structural/binding, and timestamp-imprint checks passed —
	// even if X.509 CA chain building or TSA chain trust returned Indeterminate (in which case
	// XAdES.Chains is nil). Nil on any cryptographic, format, or XAdES structural/constraint failure.
	XAdES *XAdESResult
	// Chain is the validated certificate chain (leaf first) when one was established.
	Chain []*x509.Certificate
	// BestSignatureTime is the earliest time the signature is proven to have existed (EN 319 102-1
	// §5.5.3 / §5.5.4): the earliest trusted SignatureTimeStamp generation time, else the current
	// time. Set by ProcessWithTime and ProcessArchival; HasBestSignatureTime reports whether it was
	// populated.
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
// PASSED/FAILED/INDETERMINATE model is why Validate returns a report while Verify* return an error).
// Each process starts from the previous one's result (see ValidationProcess): a higher process can
// RECOVER the recoverable INDETERMINATE outcomes of a lower one (a revocation/expiry/crypto-sunset the
// signature is proven to predate), but it also applies the additional acceptance checks its tier
// mandates (e.g. time-stamp delay and timestamp coherence in §5.5), so it is not a pure refinement —
// a higher process may report INDETERMINATE where the Basic process PASSED.
func (v *Verifier) Validate(doc *Document, sigEl *Element, process ValidationProcess) *ValidationReport {
	edoc, esig := etreeDoc(doc), etreeEl(sigEl)
	var rep *ValidationReport
	switch process {
	case ProcessBasic:
		rep = v.validateBasic(edoc, esig)
	case ProcessWithTime:
		rep = v.validateWithTime(edoc, esig)
	case ProcessArchival:
		rep = v.validateArchival(edoc, esig)
	default:
		return &ValidationReport{Indication: Indeterminate, Detail: fmt.Sprintf("xmldsig: unknown validation process %d", int(process))}
	}
	v.applyBaselineSAV(rep, esig)
	return rep
}

func (v *Verifier) parseAndCheckBasicInput(doc *etree.Document, sigEl *etree.Element) (*Signature, *ValidationReport) {
	if err := checkVerificationDocument(doc); err != nil {
		return nil, &ValidationReport{Indication: Failed, SubIndication: FormatFailure, Detail: err.Error()}
	}
	// §5.2.2 Format Checking: the signature must parse into the (XAdES) AdES structure well enough
	// for the cryptographic block to process it.
	sig, err := parseSignature(sigEl)
	if err != nil {
		return nil, &ValidationReport{Indication: Failed, SubIndication: FormatFailure, Detail: err.Error()}
	}
	if findQualifyingPropertiesOpts(sigEl, v.policy().AllowLegacyXAdES) == nil {
		return nil, &ValidationReport{Indication: Failed, SubIndication: FormatFailure, Detail: "xmldsig: not a XAdES signature (no QualifyingProperties)"}
	}
	return sig, nil
}

// validateBasic runs the EN 319 102-1 Basic Signature validation process (§5.3) over the XAdES
// signature sigEl.
func (v *Verifier) validateBasic(doc *etree.Document, sigEl *etree.Element) *ValidationReport {
	sig, failRep := v.parseAndCheckBasicInput(doc, sigEl)
	if failRep != nil {
		return failRep
	}
	rep, _ := v.validateBasicChecked(doc, sigEl, sig)
	return rep
}

func (v *Verifier) validateBasicChecked(doc *etree.Document, sigEl *etree.Element, sig *Signature) (*ValidationReport, *Signature) {
	res, err := v.verifyXAdESChecked(doc, sigEl, sig)
	if err == nil {
		rep := &ValidationReport{Indication: Passed, SigningCert: res.SigningCert, XAdES: res}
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
		return rep, sig
	}

	var leaf *x509.Certificate
	if res != nil {
		leaf = res.SigningCert
	}
	ind, sub := classifyValidation(err, leaf)
	// §5.2.6 step 7: an expired signing certificate is OUT_OF_BOUNDS_NOT_REVOKED when it is KNOWN not
	// to have been revoked (fresh revocation data confirms a good status), and REVOKED_NO_POE when the
	// revocation data shows it revoked (revocation dominates the expiry, step 4-b). Otherwise (status
	// unknown) it stays OUT_OF_BOUNDS_NO_POE.
	if sub == OutOfBoundsNoPOE {
		sub = v.refineExpiredLeaf(doc, sigEl, sig, leaf)
	}
	rep := &ValidationReport{Indication: ind, SubIndication: sub, Detail: err.Error()}
	if res != nil {
		rep.SigningCert = res.SigningCert
		rep.XAdES = res
		if len(res.Chains) > 0 {
			rep.Chain = res.Chains[0]
		}
	}
	return rep, sig
}

// refineExpiredLeaf distinguishes the §5.2.6-step-7 expiry sub-indications for a signing certificate
// that x509 chain validation rejected as expired: REVOKED_NO_POE if authenticated revocation data
// shows it revoked, OUT_OF_BOUNDS_NOT_REVOKED if such data confirms a fresh good status, else
// OUT_OF_BOUNDS_NO_POE (status unknown). It rebuilds the chain at a date within the certificate's
// validity (the expiry is exactly why the current-time chain build failed) and reuses the time-aware
// revocation check at the verifier's current time.
func (v *Verifier) refineExpiredLeaf(doc *etree.Document, sigEl *etree.Element, sig *Signature, leaf *x509.Certificate) SubIndication {
	_ = doc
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
	if rep == nil || v.RequireBaseline == nil || rep.Indication == Failed {
		return
	}
	if err := checkBaseline(sigEl, *v.RequireBaseline); err != nil {
		if rep.Indication == Passed {
			rep.Indication, rep.SubIndication, rep.Detail = Indeterminate, SigConstraintsFailure, err.Error()
		}
		rep.XAdES, rep.SigningCert, rep.Chain = nil, nil, nil
	}
}

// checkCryptoConstraintsAt re-applies the §5.2.8 algorithm-suitability check — allow-list AND
// reliability sunset (Policy.AlgorithmExpiry) — at time t. For the SignedInfo algorithms it iterates
// the SAME signedInfoAlgorithms enumeration the Basic gate (checkAlgorithms) uses, so it can never
// police a narrower set than the gate. It also re-checks the XAdES SigningCertificate CertDigest
// method(s).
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
	for _, method := range signingCertDigestMethods(sigEl, p.AllowLegacyXAdES) {
		if err := check(method, p.Digest); err != nil {
			return err
		}
	}
	return nil
}

// signingCertDigestMethods returns the digest algorithm(s) of the signature's SigningCertificate(V2)
// CertDigest entries, when present.
func signingCertDigestMethods(sigEl *etree.Element, allowLegacy bool) []AlgorithmID {
	ssp := xadesChildOpts(xadesChildOpts(findQualifyingPropertiesOpts(sigEl, allowLegacy), "SignedProperties", allowLegacy), "SignedSignatureProperties", allowLegacy)
	if ssp == nil {
		return nil
	}
	var out []AlgorithmID
	if scV2 := xadesChildOpts(ssp, "SigningCertificateV2", allowLegacy); scV2 != nil {
		if cd := xadesChildOpts(xadesChildOpts(scV2, "Cert", allowLegacy), "CertDigest", allowLegacy); cd != nil {
			if dm := childElem(cd, NamespaceDS, elemDigestMethod); dm != nil {
				out = append(out, AlgorithmID(unprefixedAttr(dm, attrAlgorithm)))
			}
		}
	}
	if scV1 := xadesChildOpts(ssp, "SigningCertificate", allowLegacy); scV1 != nil {
		for _, certEl := range xadesChildrenOpts(scV1, "Cert", allowLegacy) {
			if cd := xadesChildOpts(certEl, "CertDigest", allowLegacy); cd != nil {
				if dm := childElem(cd, NamespaceDS, elemDigestMethod); dm != nil {
					out = append(out, AlgorithmID(unprefixedAttr(dm, attrAlgorithm)))
				}
			}
		}
	}
	return out
}

// signatureValidationMaterial assembles the certificate union (KeyInfo ∪ CertificateValues ∪
// TimeStampValidationData certs) and revocation data (RevocationValues ∪ TimeStampValidationData ∪ the
// verifier-supplied CRLs/OCSP) carried by or configured for the signature — the material the X.509
// validation building block draws on (EN 319 102-1 §5.2.6 "Other Certificates" + Certificate
// Validation Data), without the POE machinery.
func (v *Verifier) signatureValidationMaterial(sig *Signature, sigEl *etree.Element) ([]*x509.Certificate, []*x509.RevocationList, []*ocsp.Response) {
	allowLegacy := v.policy().AllowLegacyXAdES
	var union []*x509.Certificate
	if sig != nil && sig.KeyInfo != nil {
		union = append(union, keyInfoCertificates(sig.KeyInfo)...)
	}
	if cv, err := certificateValueUnionOpts(sigEl, allowLegacy); err == nil {
		union = append(union, cv...)
	}
	crls := append([]*x509.RevocationList(nil), v.CRLs...)
	ocsps := append([]*ocsp.Response(nil), v.OCSPResponses...)
	if usp := xadesChildOpts(xadesChildOpts(findQualifyingPropertiesOpts(sigEl, allowLegacy), "UnsignedProperties", allowLegacy), "UnsignedSignatureProperties", allowLegacy); usp != nil {
		if ec, eo, err := parseRevocationValuesOpts(usp, allowLegacy); err == nil {
			crls, ocsps = append(crls, ec...), append(ocsps, eo...)
		}
		if tsvd, err := parseTimeStampValidationDataOpts(usp, allowLegacy); err == nil {
			for _, t := range tsvd {
				union = append(union, t.Certificates...)
				crls, ocsps = append(crls, t.CRLs...), append(ocsps, t.OCSPs...)
			}
		}
	}
	return union, crls, ocsps
}

// validateWithTime runs the EN 319 102-1 §5.5 validation process for Signatures with Time and
// Signatures with Long-Term Validation Material.
func (v *Verifier) validateWithTime(doc *etree.Document, sigEl *etree.Element) *ValidationReport {
	sig, failRep := v.parseAndCheckBasicInput(doc, sigEl)
	if failRep != nil {
		return failRep
	}
	rep, _ := v.validateWithTimeChecked(doc, sigEl, sig)
	return rep
}

func (v *Verifier) validateWithTimeChecked(doc *etree.Document, sigEl *etree.Element, sig *Signature) (*ValidationReport, *Signature) {
	rep, sig := v.validateBasicChecked(doc, sigEl, sig)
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
		return rep, sig
	}

	// §5.5.4 steps 1, 3: best-signature-time is the earliest trusted SignatureTimeStamp generation
	// time, or current time when none is trusted.
	bst := v.bestSignatureTimeParsed(doc, sigEl, sig)
	rep.BestSignatureTime, rep.HasBestSignatureTime = bst, true

	// §5.5.4 step 4)a) / 6 / 7: re-judge the chain's revocation status at best-signature-time when
	// the Basic process established a current-time chain (len(rep.XAdES.Chains) > 0). With the
	// time-aware revocation check, a revocation/suspension effective only after best-signature-time
	// no longer applies, so the chain clears to TOTAL-PASSED. (An expired+revoked leaf has Chains==nil
	// and requires §5.6 ProcessArchival past-signature validation rather than §5.5.)
	if recoverable && rep.XAdES != nil && len(rep.XAdES.Chains) > 0 && v.checkChainRevocation(rep.XAdES, bst) == NoSubIndication {
		rep.Indication, rep.SubIndication = Passed, NoSubIndication
	}
	// §5.5.4 step 4)d): for OUT_OF_BOUNDS_NOT_REVOKED the recovery turns on whether the signature is
	// proven (best-signature-time) to have existed within the signing certificate's validity:
	// before notBefore → FAILED/NOT_YET_VALID (step 4)d)a); within validity → recover; after expiry →
	// no recovery (step 4)d)c).
	if oobRecoverable {
		if leaf := rep.SigningCert; leaf != nil {
			switch {
			case bst.Before(leaf.NotBefore):
				rep.Indication, rep.SubIndication = Failed, NotYetValid
				rep.XAdES, rep.SigningCert, rep.Chain = nil, nil, nil
			case !bst.After(leaf.NotAfter):
				rep.Indication, rep.SubIndication = Passed, NoSubIndication
				if rep.Chain == nil {
					union, _, _ := v.signatureValidationMaterial(sig, sigEl)
					if chain, ok := v.buildPastChain(leaf, union); ok {
						rep.Chain = chain
					}
				}
			}
		}
	}
	// §5.5.4 step 4)c: recover CRYPTO_CONSTRAINTS_FAILURE_NO_POE when every algorithm was still reliable
	// at best-signature-time (re-running the constraints check at that time; an off-allow-list algorithm
	// has no sunset and so never clears).
	if cryptoRecoverable {
		if sig != nil && v.checkCryptoConstraintsAt(sigEl, sig.SignedInfo, bst) == nil {
			rep.Indication, rep.SubIndication = Passed, NoSubIndication
		}
	}
	// §5.5.4 step 4)e: timestamp coherence — a SignatureTimeStamp must be posterior to any content
	// (data-object) timestamp (RFC 3161 §2.4.2 ordering).
	if rep.Indication == Passed && rep.XAdES != nil && !timestampsCoherent(rep.XAdES) {
		rep.Indication, rep.SubIndication, rep.Detail = Indeterminate, TimestampOrderFailure, "xmldsig: a SignatureTimeStamp predates a data-object timestamp"
	}
	// §5.5.4 steps 5, 8: the post-recovery SAV — time-stamp delay and the baseline constraint.
	v.applyPostRecoverySAV(rep, sigEl, bst)
	return rep, sig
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
	pol := v.policy()
	// §5.5.4 step 5 / §5.6.3 step 8: the time-stamp-delay check applies only when the signature CONTAINS
	// a SignatureTimeStamp token AND the constraints specify a delay (so a B-B signature is not failed by
	// a configured delay it cannot be subject to). When it does apply:
	//   a) no SigningTime present → INDETERMINATE/SIG_CONSTRAINTS_FAILURE (the delay cannot be checked);
	//   b) SigningTime present → require best-signature-time within the delay after the claimed time.
	if rep.Indication == Passed {
		if d := pol.TimeStampDelay; d > 0 && hasSignatureTimeStampOpts(sigEl, pol.AllowLegacyXAdES) {
			switch st, ok := parseSigningTimeOpts(sigEl, pol.AllowLegacyXAdES); {
			case !ok:
				rep.Indication, rep.SubIndication, rep.Detail = Indeterminate, SigConstraintsFailure, "xmldsig: time-stamp delay configured but the signature has no SigningTime"
				rep.XAdES, rep.SigningCert, rep.Chain = nil, nil, nil
			case !bst.Before(st.Add(d)):
				rep.Indication, rep.SubIndication, rep.Detail = Indeterminate, SigConstraintsFailure, "xmldsig: best-signature-time exceeds the configured time-stamp delay after SigningTime"
				rep.XAdES, rep.SigningCert, rep.Chain = nil, nil, nil
			}
		}
	}
	v.applyBaselineSAV(rep, sigEl)
}

// hasSignatureTimeStamp reports whether the signature carries at least one SignatureTimeStamp unsigned
// property (the §5.5.4-step-5 / §5.6.3-step-8 precondition for the time-stamp-delay constraint).
func hasSignatureTimeStamp(sigEl *etree.Element) bool {
	return hasSignatureTimeStampOpts(sigEl, false)
}

func hasSignatureTimeStampOpts(sigEl *etree.Element, allowLegacy bool) bool {
	usp := xadesChildOpts(xadesChildOpts(findQualifyingPropertiesOpts(sigEl, allowLegacy), "UnsignedProperties", allowLegacy), "UnsignedSignatureProperties", allowLegacy)
	return usp != nil && len(xadesChildrenOpts(usp, "SignatureTimeStamp", allowLegacy)) > 0
}

// bestSignatureTime returns the earliest generation time among the signature's trusted
// SignatureTimeStamp tokens (EN 319 102-1 §5.5.4 steps 1, 3), or the current time when none is
// trusted.
func (v *Verifier) bestSignatureTime(doc *etree.Document, sigEl *etree.Element) time.Time {
	if v.TSARoots == nil {
		return v.now()
	}
	sig, err := parseSignature(sigEl)
	if err != nil {
		return v.now()
	}
	return v.bestSignatureTimeParsed(doc, sigEl, sig)
}

func (v *Verifier) bestSignatureTimeParsed(doc *etree.Document, sigEl *etree.Element, sig *Signature) time.Time {
	best := v.now()
	if v.TSARoots == nil || sig == nil {
		return best
	}
	pol := v.policy()
	allowLegacy := pol.AllowLegacyXAdES
	usp := xadesChildOpts(xadesChildOpts(findQualifyingPropertiesOpts(sigEl, allowLegacy), "UnsignedProperties", allowLegacy), "UnsignedSignatureProperties", allowLegacy)
	if usp == nil {
		return best
	}
	material, err := v.timestampValidationMaterialOpts(sigEl, allowLegacy)
	if err != nil {
		return best
	}
	for _, tsEl := range xadesChildrenOpts(usp, "SignatureTimeStamp", allowLegacy) {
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

// signingLeaf returns the signing leaf certificate selected from sig's KeyInfo (and, when sig.el is
// attached, its XAdES SigningCertificate(V2) / CertificateValues), using the canonical selector.
func signingLeaf(sig *Signature) *x509.Certificate {
	if sig == nil {
		return nil
	}
	var extra []*x509.Certificate
	if sig.el != nil {
		extra, _ = certificateValueUnionOpts(sig.el, true)
	}
	method := AlgorithmID("")
	if sig.SignedInfo != nil {
		method = sig.SignedInfo.SignatureMethod
	}
	pol := DefaultPolicy()
	pol.AllowLegacyXAdES = true
	leaf, _ := selectSigningCertificate(sig, sig.el, extra, method, nil, pol)
	return leaf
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
	case errors.Is(err, ErrNoTrustRoots):
		return Indeterminate, NoCertificateChainFound // §5.2.6
	case errors.Is(err, ErrAlgorithmNotAllowed):
		// A disallowed or unsuitable algorithm is a §5.2.8 cryptographic-constraints failure —
		// INDETERMINATE, not FAILED. The §5.5/§5.6 processes re-apply the constraints at
		// best-signature-time / a POE (checkCryptoConstraintsAt): a genuine reliability sunset proven to
		// predate the sunset recovers, while an algorithm merely off the allow-list does NOT (it was
		// never reliable).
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
		// validation time within the validity window (the §5.5 process).
		if certInvalid.Reason == x509.Expired && leaf != nil && certInvalid.Cert != nil && certInvalid.Cert.Equal(leaf) {
			return Indeterminate, OutOfBoundsNoPOE
		}
		return Indeterminate, CertificateChainGeneralFailure // §5.2.6
	}
	// Passed parsing but failed a signature-element / XAdES obligation (e.g. SignedProperties not
	// covered, SigningCertificate binding, Target mismatch, weak RSA key).
	return Indeterminate, SigConstraintsFailure // §5.2.8
}
