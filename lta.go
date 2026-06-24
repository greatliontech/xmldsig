package xmldsig

import (
	"bytes"
	"crypto/x509"
	"time"

	"github.com/beevik/etree"
	"golang.org/x/crypto/ocsp"
)

// poeSet records proofs of existence (EN 319 102-1 §5.6.2.3): for each object, the EARLIEST time the
// object is proven to have existed. Objects are keyed by their DER encoding; the signature value is
// tracked separately. A timestamp lowers an object's POE to its generation time; a POE is never
// raised. "A POE at or before t" holds iff the earliest recorded time is not after t.
type poeSet struct {
	sig     time.Time // earliest proven existence of the signature value
	hasSig  bool
	objects map[string]time.Time // earliest proven existence per object (key = DER)
}

func newPOESet() *poeSet { return &poeSet{objects: map[string]time.Time{}} }

func (p *poeSet) addSig(t time.Time) {
	if !p.hasSig || t.Before(p.sig) {
		p.sig, p.hasSig = t, true
	}
}

func (p *poeSet) add(der []byte, t time.Time) {
	k := string(der)
	if e, ok := p.objects[k]; !ok || t.Before(e) {
		p.objects[k] = t
	}
}

// poe returns the earliest proven-existence time for the object, if any.
func (p *poeSet) poe(der []byte) (time.Time, bool) {
	t, ok := p.objects[string(der)]
	return t, ok
}

// hasPOEAtOrBefore reports whether the object has a proof of existence no later than t.
func (p *poeSet) hasPOEAtOrBefore(der []byte, t time.Time) bool {
	e, ok := p.objects[string(der)]
	return ok && !e.After(t)
}

// ltaContext is the material the §5.6 process derives from a signature: the accumulated POE set, the
// signing certificate, the candidate certificate union, the embedded revocation data, and
// best-signature-time (the earliest proven existence of the signature value).
type ltaContext struct {
	poe     *poeSet
	leaf    *x509.Certificate
	union   []*x509.Certificate // candidate certificates, including the leaf
	crls    []*x509.RevocationList
	ocsps   []*ocsp.Response
	bestSig time.Time
}

// buildLTAContext walks the signature's unsigned properties in document order, building the POE set
// (EN 319 102-1 §5.6.3 steps 2, 4, 5 and the POE-extraction building block §5.6.2.3). Every embedded
// object gets a proof of existence at the current time; each TSA-trusted timestamp then lowers the
// POE of everything it covers to its generation time. Timestamps are validated independently of the
// (possibly expired/revoked) signing chain — a timestamp's trust derives from the TSA — so the POE
// set is available even when the signing certificate has expired. Returns ok=false when there is no
// LTA material to work with or no TSA trust anchors are configured.
func (v *Verifier) buildLTAContext(doc *etree.Document, sigEl *etree.Element) (*ltaContext, bool) {
	if v.TSARoots == nil {
		return nil, false // without TSA trust anchors no timestamp is a trusted POE (§5.4)
	}
	sig, err := ParseSignature(sigEl)
	if err != nil {
		return nil, false
	}
	leaf := signingLeaf(sig)
	if leaf == nil {
		return nil, false
	}
	qp := findQualifyingProperties(sigEl)
	if qp == nil {
		return nil, false
	}
	usp := xadesChild(xadesChild(qp, "UnsignedProperties"), "UnsignedSignatureProperties")
	if usp == nil {
		return nil, false
	}

	now := v.now()
	policy := v.policy()
	poe := newPOESet()
	poe.addSig(now) // §5.6.3 step 2: a POE for the signature value at the current time.

	// Pre-collect every certificate the signature carries (KeyInfo ∪ CertificateValues ∪ every
	// TimeStampValidationData), regardless of document order, so each timestamp's TSA chain can be built
	// from the full validation-data set — a newer archive timestamp's TimeStampValidationData may carry
	// an older archive timestamp's TSA-chain certificates (§5.6 multi-archive POE chain).
	allCerts := append([]*x509.Certificate(nil), keyInfoCertificates(sig.KeyInfo)...)
	for _, child := range usp.ChildElements() {
		switch {
		case child.NamespaceURI() == NamespaceXAdES && child.Tag == "CertificateValues":
			if cs, err := parseEncapsulatedCerts(child); err == nil {
				allCerts = append(allCerts, cs...)
			}
		case child.NamespaceURI() == NamespaceXAdES141 && child.Tag == "TimeStampValidationData":
			if cv := xadesChild(child, "CertificateValues"); cv != nil {
				if cs, err := parseEncapsulatedCerts(cv); err == nil {
					allCerts = append(allCerts, cs...)
				}
			}
		}
	}

	// The KeyInfo certificates precede every unsigned property, so every archive timestamp covers them.
	union := []*x509.Certificate(nil)
	var crls []*x509.RevocationList
	var ocsps []*ocsp.Response
	var seen [][]byte // DER of every object covered by an archive timestamp at this point, in order
	for _, c := range keyInfoCertificates(sig.KeyInfo) {
		union = append(union, c)
		seen = append(seen, c.Raw)
		poe.add(c.Raw, now)
	}
	addCerts := func(cs []*x509.Certificate) {
		for _, c := range cs {
			union = append(union, c)
			seen = append(seen, c.Raw)
			poe.add(c.Raw, now)
		}
	}
	addRev := func(rs []*x509.RevocationList, os []*ocsp.Response) {
		for _, r := range rs {
			crls = append(crls, r)
			seen = append(seen, r.Raw)
			poe.add(r.Raw, now)
		}
		for _, o := range os {
			ocsps = append(ocsps, o)
			seen = append(seen, o.Raw)
			poe.add(o.Raw, now)
		}
	}

	for _, child := range usp.ChildElements() {
		ns, tag := child.NamespaceURI(), child.Tag
		switch {
		case ns == NamespaceXAdES && tag == "CertificateValues":
			cs, err := parseEncapsulatedCerts(child)
			if err != nil {
				return nil, false
			}
			addCerts(cs)
		case ns == NamespaceXAdES && tag == "RevocationValues":
			rs, os, err := parseEncapsulatedRevocation(child)
			if err != nil {
				return nil, false
			}
			addRev(rs, os)
		case ns == NamespaceXAdES141 && tag == "TimeStampValidationData":
			if cv := xadesChild(child, "CertificateValues"); cv != nil {
				cs, err := parseEncapsulatedCerts(cv)
				if err != nil {
					return nil, false
				}
				addCerts(cs)
			}
			if rv := xadesChild(child, "RevocationValues"); rv != nil {
				rs, os, err := parseEncapsulatedRevocation(rv)
				if err != nil {
					return nil, false
				}
				addRev(rs, os)
			}
		case ns == NamespaceXAdES && tag == "SignatureTimeStamp":
			c14n, prefixes := timestampC14N(child)
			input, err := signatureTimeStampInput(doc, sig, c14n, prefixes)
			if err != nil {
				continue
			}
			if info, err := verifyTimeStampToken(child, input, policy, v.TSARoots, allCerts...); err == nil {
				poe.addSig(info.Time) // POE for the signature value at the timestamp's generation time
			}
		case tag == "ArchiveTimeStamp" && (ns == NamespaceXAdES || ns == NamespaceXAdES141):
			c14n, prefixes := timestampC14N(child)
			input, err := archiveTimeStampInput(doc, sig, qp, usp, child, c14n, prefixes, v.idAttrs())
			if err != nil {
				continue
			}
			info, err := verifyTimeStampToken(child, input, policy, v.TSARoots, allCerts...)
			if err != nil {
				continue
			}
			// §5.6.2.3: the archive timestamp covers the signature value and every object seen so far,
			// so each gets a POE at the timestamp's generation time.
			poe.addSig(info.Time)
			for _, der := range seen {
				poe.add(der, info.Time)
			}
		}
	}

	// Verifier-supplied revocation data (Verifier.CRLs / OCSPResponses) is not part of the signature,
	// so no archive timestamp covers it (it is NOT added to `seen`); it joins the revocation set with a
	// current-time POE so it can participate in validation-time sliding (§5.6.2.2) and past certificate
	// validation, exactly as the Basic/§5.5 processes already consult it.
	for _, r := range v.CRLs {
		crls = append(crls, r)
		poe.add(r.Raw, now)
	}
	for _, o := range v.OCSPResponses {
		if len(o.Raw) > 0 {
			ocsps = append(ocsps, o)
			poe.add(o.Raw, now)
		}
	}

	return &ltaContext{poe: poe, leaf: leaf, union: union, crls: crls, ocsps: ocsps, bestSig: poe.sig}, true
}

// revInstance is one authenticated, in-scope revocation status instance selected for the validation
// time sliding process.
type revInstance struct {
	issuance   time.Time // thisUpdate (CRL) / thisUpdate (OCSP)
	nextUpdate time.Time
	revoked    bool
	revTime    time.Time
}

// selectRevocationForSliding returns the authenticated revocation instances usable to ascertain
// cert's status at control-time (EN 319 102-1 §5.6.2.2 step 2a): signed by the chain-validated
// issuer, in scope (matching issuer DN), issued before control-time, and proven by the POE set to
// have existed at or before control-time.
func selectRevocationForSliding(cert, issuer *x509.Certificate, crls []*x509.RevocationList, ocsps []*ocsp.Response, poe *poeSet, control time.Time) []revInstance {
	var out []revInstance
	for _, crl := range crls {
		if !bytes.Equal(crl.RawIssuer, cert.RawIssuer) || crl.CheckSignatureFrom(issuer) != nil {
			continue
		}
		if !crl.ThisUpdate.Before(control) || !poe.hasPOEAtOrBefore(crl.Raw, control) {
			continue
		}
		in := revInstance{issuance: crl.ThisUpdate, nextUpdate: crl.NextUpdate}
		for _, e := range crl.RevokedCertificateEntries {
			if e.SerialNumber.Cmp(cert.SerialNumber) == 0 {
				in.revoked, in.revTime = true, e.RevocationTime
				break
			}
		}
		out = append(out, in)
	}
	for _, resp := range ocsps {
		if len(resp.Raw) == 0 {
			continue
		}
		r, err := ocsp.ParseResponse(resp.Raw, issuer)
		if err != nil {
			continue // unauthenticated against this issuer
		}
		if r.Certificate != nil && !r.Certificate.Equal(issuer) && !hasOCSPSigningEKU(r.Certificate) {
			continue // delegated responder without OCSPSigning EKU (RFC 6960 §4.2.2.2)
		}
		if r.SerialNumber == nil || r.SerialNumber.Cmp(cert.SerialNumber) != 0 {
			continue
		}
		if !r.ThisUpdate.Before(control) || !poe.hasPOEAtOrBefore(resp.Raw, control) {
			continue
		}
		in := revInstance{issuance: r.ThisUpdate, nextUpdate: r.NextUpdate}
		if r.Status == ocsp.Revoked {
			in.revoked, in.revTime = true, r.RevokedAt
		}
		out = append(out, in)
	}
	return out
}

// slideControlTime runs the EN 319 102-1 §5.6.2.2 validation time sliding process over the chain
// (leaf first), shell model. control-time starts at the current time and slides backward each time a
// certificate is proven revoked (to its revocation time) or its freshest revocation data is not fresh
// at control-time (to that data's issuance time). It only ever moves backward (the §5.6.2.2 "slide to
// the past" invariant). Returns ok=false when some certificate has no usable revocation data (the
// §5.6.2.2 NO_POE output, which the §5.6.2.4 step-2 caller maps to the current-time sub-indication).
// Cryptographic-constraints sliding (§5.6.2.2 step 2d) is not applied — the Policy
// carries no per-algorithm reliability dates (see docs/issues/sva-56-lta-refinements.md).
func (v *Verifier) slideControlTime(chain []*x509.Certificate, poe *poeSet, crls []*x509.RevocationList, ocsps []*ocsp.Response) (time.Time, bool) {
	control := v.now()
	// From the certificate issued by the trust anchor (chain[len-2]) down to the leaf (chain[0]); the
	// trust anchor itself (chain[len-1]) is trusted and not revocation-checked.
	for i := len(chain) - 2; i >= 0; i-- {
		cert, issuer := chain[i], chain[i+1]
		insts := selectRevocationForSliding(cert, issuer, crls, ocsps, poe, control)
		if len(insts) == 0 {
			return time.Time{}, false // §5.6.2.2 step 2a: no usable revocation data (NO_POE)
		}
		// §5.6.2.2 step 2b: revoked in any instance → slide to the revocation time of the latest-issued
		// instance that marks it revoked (shell model).
		var revoked *revInstance
		for j := range insts {
			if insts[j].revoked && (revoked == nil || insts[j].issuance.After(revoked.issuance)) {
				revoked = &insts[j]
			}
		}
		if revoked != nil {
			if revoked.revTime.Before(control) {
				control = revoked.revTime
			}
			continue
		}
		// §5.6.2.2 step 2c: not revoked → if the latest-issued instance is not fresh at control-time,
		// slide to the earlier of control-time and that instance's issuance time.
		latest := insts[0]
		for _, in := range insts[1:] {
			if in.issuance.After(latest.issuance) {
				latest = in
			}
		}
		if !isFresh(latest.issuance, latest.nextUpdate, control) && latest.issuance.Before(control) {
			control = latest.issuance
		}
	}
	return control, true
}

// buildPastChain builds a certificate chain for the leaf at a date within the validity intersection
// (EN 319 102-1 §5.6.2.1 step 2, shell model), WITHOUT revocation checking — so an expired leaf still
// produces a chain. leaf.NotBefore is a date in the intersection for a normal hierarchy (every issuer
// predates the certificate it signs, so it is valid at leaf.NotBefore). If an issuer's NotBefore is
// after leaf.NotBefore (an out-of-order hierarchy), x509.Verify finds no chain valid at that instant
// and this returns ok=false — a conservative INDETERMINATE, never a false PASS.
func (v *Verifier) buildPastChain(leaf *x509.Certificate, union []*x509.Certificate) ([]*x509.Certificate, bool) {
	if v.Roots == nil {
		return nil, false
	}
	inter := x509.NewCertPool()
	if v.Intermediates != nil {
		inter = v.Intermediates.Clone()
	}
	for _, c := range union {
		if !c.Equal(leaf) {
			inter.AddCert(c)
		}
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         v.Roots,
		Intermediates: inter,
		CurrentTime:   leaf.NotBefore,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil || len(chains) == 0 {
		return nil, false
	}
	return chains[0], true
}

// pastCertificateValidation runs the EN 319 102-1 §5.6.2.1 process: build a chain at a past date in
// the validity intersection (no revocation, no sunset), then slide control-time. Returns the chain and
// the calculated validation time, or ok=false (NO_CERTIFICATE_CHAIN_FOUND / NO_POE).
func (v *Verifier) pastCertificateValidation(ctx *ltaContext) ([]*x509.Certificate, time.Time, bool) {
	chain, ok := v.buildPastChain(ctx.leaf, ctx.union)
	if !ok {
		return nil, time.Time{}, false
	}
	control, ok := v.slideControlTime(chain, ctx.poe, ctx.crls, ctx.ocsps)
	if !ok {
		return nil, time.Time{}, false
	}
	return chain, control, true
}

// poeWithinValidity reports whether the POE set proves cert existed at a time within cert's own
// validity period (EN 319 102-1 §5.6.2.4 step 1).
func poeWithinValidity(poe *poeSet, cert *x509.Certificate) bool {
	t, ok := poe.poe(cert.Raw)
	return ok && !t.Before(cert.NotBefore) && !t.After(cert.NotAfter)
}

// pastSignatureValidation runs the EN 319 102-1 §5.6.2.4 past signature validation building block for
// the OUT_OF_BOUNDS_NO_POE case (an expired signing certificate): it confirms the issuer was reliable
// when the revocation data was used (step 1), runs past certificate validation (step 2), and — when a
// proof of existence of the signature value precedes the resulting validation time — recovers to
// PASSED if best-signature-time falls within the signing certificate's validity, or FAILED/
// NOT_YET_VALID if it predates the certificate's issuance (step 3). Other current-time sub-indications
// are returned unchanged (their §5.6 branches are deferred; see docs/issues/sva-56-lta-refinements.md).
func (v *Verifier) pastSignatureValidation(currentSub SubIndication, ctx *ltaContext) (Indication, SubIndication) {
	// §5.6.2.4 step 2: past certificate validation. On failure, return the current-time status (step 2
	// returns "the current time status and sub-indication with an explanation of the failure").
	chain, validationTime, ok := v.pastCertificateValidation(ctx)
	if !ok {
		return Indeterminate, currentSub
	}
	// §5.6.2.4 step 1: sig_cert_revocation_poe-status. There must be a POE for the signing certificate's
	// issuer within the issuer's validity, so the issuer could legitimately issue the revocation data.
	// The trust anchor is inherently trusted and needs no POE. This status is HELD (an internal
	// variable) and surfaced only at step 7, so a step-3 outcome (NOT_YET_VALID) is not lost.
	issuer := ctx.leaf
	issuerIsAnchor := false
	if len(chain) >= 2 {
		issuer = chain[1]
		issuerIsAnchor = chain[1].Equal(chain[len(chain)-1])
	}
	sigCertStatus := NoSubIndication // PASSED-equivalent
	if !issuerIsAnchor && !poeWithinValidity(ctx.poe, issuer) {
		sigCertStatus = RevocationOutOfBoundsNoPOE
	}
	// §5.6.2.4 step 3: a proof of existence of the signature value at or before the validation time is
	// required for the proof to bear on this signature.
	if !ctx.poe.hasSig || ctx.poe.sig.After(validationTime) {
		return Indeterminate, currentSub
	}
	switch currentSub {
	case OutOfBoundsNoPOE, OutOfBoundsNotRevoked, RevocationOutOfBoundsNoPOE, RevokedNoPOE:
		// §5.6.2.4 step 3: a best-signature-time within the signing certificate's validity recovers all
		// of these (step 3b → step 7); a best-signature-time before notBefore fails (step 3a). For
		// REVOKED_NO_POE the recovery is sound because the step-3 POE guard above already required a POE
		// of the signature value at or before the slid validation time — and slideControlTime slides the
		// control time to the certificate's revocation time — so the signature is proven to predate the
		// revocation (a certificate revoked BEFORE signing has poe.sig after the slid time and is not
		// recovered here).
		switch {
		case ctx.bestSig.Before(ctx.leaf.NotBefore):
			return Failed, NotYetValid // §5.6.2.4 step 3a — pre-empts step 7
		case ctx.bestSig.After(ctx.leaf.NotAfter):
			// On the after-expiry path the two branches differ: the REVOKED / REVOCATION_OUT_OF_BOUNDS
			// branch downgrades to OUT_OF_BOUNDS_NOT_REVOKED (step 3c) — "known not revoked, but out of
			// bounds" — whereas the OUT_OF_BOUNDS branch has no step 3c and keeps its current status.
			if currentSub == RevocationOutOfBoundsNoPOE || currentSub == RevokedNoPOE {
				return Indeterminate, OutOfBoundsNotRevoked
			}
			return Indeterminate, currentSub
		}
		// §5.6.2.4 step 3b → step 7: return the held sig_cert_revocation_poe-status.
		if sigCertStatus != NoSubIndication {
			return Indeterminate, sigCertStatus
		}
		return Passed, NoSubIndication
	default:
		return Indeterminate, currentSub
	}
}

// ltaRecoverable reports whether the §5.6 process can improve a §5.5 outcome with this sub-indication:
// the OUT_OF_BOUNDS family (an expired signing certificate, with revocation status unknown or confirmed
// good) and REVOCATION_OUT_OF_BOUNDS_NO_POE (the revocation data's issuer expired) — all recovered via
// the §5.6.2.4 step-3 OUT_OF_BOUNDS / REVOCATION_OUT_OF_BOUNDS branches. The remaining §5.6.3-step-3
// continue cases (REVOKED_CA_NO_POE, suspended TRY_LATER) are deferred (docs/issues/sva-56-lta-refinements.md).
func ltaRecoverable(sub SubIndication) bool {
	switch sub {
	case OutOfBoundsNoPOE, OutOfBoundsNotRevoked, RevocationOutOfBoundsNoPOE, RevokedNoPOE, CryptoConstraintsFailureNoPOE:
		return true
	default:
		return false
	}
}

// ValidateSignatureLTA runs the EN 319 102-1 §5.6 validation process for Signatures providing Long
// Term Availability and Integrity of Validation Material. It starts from the §5.5 result
// (ValidateSignatureLTV) and, when that is an INDETERMINATE outcome a proof of existence can resolve,
// builds a POE set from the signature's TSA-trusted archive timestamps and runs past signature
// validation (§5.6.2.4) — recovering, in particular, a signature whose signing certificate has expired
// but which is proven (by the archive-timestamp POE chain plus historical revocation data) to have
// been valid and non-revoked while it still existed. It never turns a TOTAL-FAILED, or a
// non-recoverable INDETERMINATE, into TOTAL-PASSED.
func (v *Verifier) ValidateSignatureLTA(doc *etree.Document, sigEl *etree.Element) *ValidationReport {
	rep := v.ValidateSignatureLTV(doc, sigEl) // §5.6.3 step 3 = the §5.5 process
	if rep.Indication == Passed {
		return rep // §5.6.3 step 3: PASSED with no constraint mandating LTA-attribute validation
	}
	if rep.Indication != Indeterminate || !ltaRecoverable(rep.SubIndication) {
		return rep
	}
	ctx, ok := v.buildLTAContext(doc, sigEl)
	if !ok {
		return rep // no LTA material / no TSA trust — only the §5.5 result is available
	}
	rep.BestSignatureTime, rep.HasBestSignatureTime = ctx.bestSig, true
	// §5.6.2.4 step 4: CRYPTO_CONSTRAINTS_FAILURE_NO_POE recovers when a POE places the signature value
	// before the algorithm's sunset (the POE may be earlier than best-signature-time — e.g. an archive
	// timestamp's — so §5.6 can recover where §5.5 could not).
	if rep.SubIndication == CryptoConstraintsFailureNoPOE {
		if sig, err := ParseSignature(sigEl); err == nil && ctx.poe.hasSig && v.checkCryptoConstraintsAt(sig.SignedInfo, ctx.poe.sig) == nil {
			rep.Indication, rep.SubIndication = Passed, NoSubIndication
		}
		v.applyPostRecoverySAV(rep, sigEl, ctx.bestSig)
		return rep
	}
	// §5.6.3 steps 6, 7: past signature validation with the accumulated POEs and best-signature-time.
	rep.Indication, rep.SubIndication = v.pastSignatureValidation(rep.SubIndication, ctx)
	// §5.6.3 steps 8-10 (SAV): time-stamp delay + baseline must hold for a recovery to reach PASSED.
	v.applyPostRecoverySAV(rep, sigEl, ctx.bestSig)
	return rep
}
