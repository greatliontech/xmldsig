package xmldsig

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"time"

	"github.com/beevik/etree"
	"github.com/digitorus/pkcs7"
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

// tsRecord is a parsed, imprint-verified time-stamp token collected by buildLTAContext for the
// §5.6.3-step-5 processing: its generation time, parsed CMS (for TSA-chain validation at a chosen time),
// and — for a not-distributed archive timestamp — the snapshot of objects it covers (covers=true).
// `trusted` is set once the token validates at current time (§5.4) or is recovered via the step-5c POE
// chain.
type tsRecord struct {
	genTime time.Time
	p7      *pkcs7.PKCS7
	covers  bool     // a not-distributed archive timestamp (covers preceding objects + timestamps)
	objs    [][]byte // the covered objects (DER), for POE extraction; nil unless covers
	trusted bool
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
		return nil, false
	}
	allowLegacy := v.policy().AllowLegacyXAdES
	union, err := certificateValueUnionOpts(sigEl, allowLegacy)
	if err != nil {
		return nil, false
	}
	res, chainErr := v.verifyChecked(doc, sigEl, nil, union)
	if res == nil || res.SigningCert == nil {
		_ = chainErr
		return nil, false
	}
	return v.buildLTAContextParsed(doc, sigEl, res.Signature, res.SigningCert)
}

func (v *Verifier) buildLTAContextParsed(doc *etree.Document, sigEl *etree.Element, parsedSig *Signature, signingCert *x509.Certificate) (*ltaContext, bool) {
	if v.TSARoots == nil || signingCert == nil {
		return nil, false // without TSA trust anchors or a verified signing certificate, no LTA recovery can proceed
	}
	sig := parsedSig
	if sig == nil {
		var err error
		sig, err = parseSignature(sigEl)
		if err != nil {
			return nil, false
		}
	}
	policy := v.policy()
	allowLegacy := policy.AllowLegacyXAdES
	leaf := signingCert
	qp, err := validateXAdESCardinality(sigEl, allowLegacy)
	if err != nil {
		return nil, false
	}
	usp := xadesChildOpts(xadesChildOpts(qp, "UnsignedProperties", allowLegacy), "UnsignedSignatureProperties", allowLegacy)
	if usp == nil {
		return nil, false
	}

	now := v.now()
	poe := newPOESet()
	poe.addSig(now) // §5.6.3 step 2: a POE for the signature value at the current time.

	// Pre-collect every certificate the signature carries (KeyInfo ∪ CertificateValues ∪ every
	// TimeStampValidationData), regardless of document order, so each timestamp's TSA chain can be built
	// from the full validation-data set — a newer archive timestamp's TimeStampValidationData may carry
	// an older archive timestamp's TSA-chain certificates (§5.6 multi-archive POE chain).
	var kiCerts []*x509.Certificate
	if sig.KeyInfo != nil {
		kiCerts = keyInfoCertificates(sig.KeyInfo)
	}
	allCerts := append([]*x509.Certificate(nil), kiCerts...)
	for _, tok := range usp.Child {
		child, ok := tok.(*etree.Element)
		if !ok {
			continue
		}
		ns := child.NamespaceURI()
		switch {
		case isXAdESNamespace(ns, allowLegacy) && child.Tag == "CertificateValues":
			if cs, err := parseEncapsulatedCertsOpts(child, allowLegacy); err == nil {
				allCerts = append(allCerts, cs...)
			}
		case isXAdESNamespace(ns, allowLegacy) && child.Tag == "TimeStampValidationData":
			if cv := xadesChildOpts(child, "CertificateValues", allowLegacy); cv != nil {
				if cs, err := parseEncapsulatedCertsOpts(cv, allowLegacy); err == nil {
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
	for _, c := range kiCerts {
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

	var stamps []tsRecord // time-stamp tokens, collected in document order for §5.6.3 step-5 processing
	for _, tok := range usp.Child {
		child, ok := tok.(*etree.Element)
		if !ok {
			continue
		}
		ns, tag := child.NamespaceURI(), child.Tag
		if !isXAdESNamespace(ns, allowLegacy) {
			continue
		}
		switch tag {
		case "CertificateValues":
			cs, err := parseEncapsulatedCertsOpts(child, allowLegacy)
			if err != nil {
				return nil, false
			}
			addCerts(cs)
		case "RevocationValues":
			rs, os, err := parseEncapsulatedRevocationOpts(child, allowLegacy)
			if err != nil {
				return nil, false
			}
			addRev(rs, os)
		case "TimeStampValidationData":
			if cv := xadesChildOpts(child, "CertificateValues", allowLegacy); cv != nil {
				cs, err := parseEncapsulatedCertsOpts(cv, allowLegacy)
				if err != nil {
					return nil, false
				}
				addCerts(cs)
			}
			if rv := xadesChildOpts(child, "RevocationValues", allowLegacy); rv != nil {
				rs, os, err := parseEncapsulatedRevocationOpts(rv, allowLegacy)
				if err != nil {
					return nil, false
				}
				addRev(rs, os)
			}
		case "SignatureTimeStamp":
			c14n, prefixes, err := timestampC14N(child, policy)
			if err != nil {
				continue
			}
			input, err := signatureTimeStampInput(doc, sig, c14n, prefixes)
			if err != nil {
				continue
			}
			info, p7, err := parseTimeStampToken(child, input, policy)
			if err != nil {
				continue // unparsable / imprint mismatch — a hard failure, never recoverable
			}
			stamps = append(stamps, tsRecord{genTime: info.Time, p7: p7})
		case "ArchiveTimeStamp":
			c14n, prefixes, err := timestampC14N(child, policy)
			if err != nil {
				continue
			}
			input, err := archiveTimeStampInputOpts(doc, sig, qp, usp, child, c14n, prefixes, v.idAttrs(), allowLegacy)
			if err != nil {
				continue
			}
			info, p7, err := parseTimeStampToken(child, input, policy)
			if err != nil {
				continue
			}
			rec := tsRecord{genTime: info.Time, p7: p7}
			if len(xadesChildrenOpts(child, "Include", allowLegacy)) == 0 {
				rec.covers = true
				rec.objs = append([][]byte(nil), seen...)
			} else {
				rec.objs = includedObjectDEROpts(doc, child, v.idAttrs(), allowLegacy)
			}
			stamps = append(stamps, rec)
		}
	}

	// §5.6.3 step 5 / §5.4: a time-stamp is trusted when its TSA certificate validates at the CURRENT
	// time. A token whose TSA certificate has expired is recovered by §5.6.3 step 5c (past signature
	// validation of the token): a later TRUSTED archive timestamp (which covers it) whose generation time
	// falls within this token's TSA certificate validity proves the token existed while its certificate
	// was still valid — so its self-attested generation time is then a trustworthy POE. Trust spreads
	// across a chain of archive timestamps, so iterate to a fixed point. Only after a token is trusted
	// are its POEs extracted (the signature value, and for a not-distributed archive timestamp the objects
	// it covers), at the token's generation time.
	tsaMaterial := timestampValidationMaterial{
		Intermediates: allCerts,
		CRLs:          append(append([]*x509.RevocationList(nil), crls...), v.CRLs...),
		OCSPs:         append(append([]*ocsp.Response(nil), ocsps...), v.OCSPResponses...),
	}
	for i := range stamps {
		if validateTSAChain(stamps[i].p7, v.TSARoots, now, tsaMaterial) == nil {
			stamps[i].trusted = true
		}
	}
	for changed := true; changed; {
		changed = false
		for i := range stamps {
			if stamps[i].trusted {
				continue
			}
			for j := i + 1; j < len(stamps); j++ { // a covering archive timestamp is LATER in document order
				// stamps[j] (trusted, covering) proves stamps[i] existed at stamps[j].genTime; validating
				// stamps[i]'s TSA chain at that time confirms its certificate was still valid then — exactly
				// the §5.6.3-step-5c condition (no separate validity-window check needed: validateTSAChain
				// enforces the signer's validity at stamps[j].genTime).
				if stamps[j].trusted && stamps[j].covers &&
					validateTSAChain(stamps[i].p7, v.TSARoots, stamps[j].genTime, tsaMaterial) == nil {
					stamps[i].trusted, changed = true, true
					break
				}
			}
		}
	}
	for i := range stamps {
		if !stamps[i].trusted {
			continue
		}
		poe.addSig(stamps[i].genTime)
		for _, der := range stamps[i].objs {
			poe.add(der, stamps[i].genTime)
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

// includedObjectDER returns the DER of every certificate / CRL / OCSP response contained in the elements
// a distributed ArchiveTimeStamp's xades:Include list references (§5.5.2.4) — the objects it covers, for
// POE extraction. A dangling or non-values Include contributes nothing.
func includedObjectDER(doc *etree.Document, ats *etree.Element, idAttrs []IDAttr) [][]byte {
	return includedObjectDEROpts(doc, ats, idAttrs, false)
}

func includedObjectDEROpts(doc *etree.Document, ats *etree.Element, idAttrs []IDAttr, allowLegacy bool) [][]byte {
	var out [][]byte
	for _, inc := range xadesChildrenOpts(ats, "Include", allowLegacy) {
		id, err := objectReferenceTarget(unprefixedAttr(inc, attrURI))
		if err != nil {
			continue
		}
		target, err := resolveID(doc.Root(), id, idAttrs)
		if err != nil || target == nil {
			continue
		}
		out = append(out, encapsulatedObjectDEROpts(target, allowLegacy)...)
	}
	return out
}

// encapsulatedObjectDER returns the DER of the certificates / CRLs / OCSP responses encapsulated in a
// CertificateValues, RevocationValues or TimeStampValidationData element (keyed identically to the POE
// set's `seen` entries, so a POE granted here matches the object).
func encapsulatedObjectDER(el *etree.Element) [][]byte {
	return encapsulatedObjectDEROpts(el, false)
}

func encapsulatedObjectDEROpts(el *etree.Element, allowLegacy bool) [][]byte {
	var out [][]byte
	addRev := func(rs []*x509.RevocationList, os []*ocsp.Response) {
		for _, r := range rs {
			out = append(out, r.Raw)
		}
		for _, o := range os {
			if len(o.Raw) > 0 {
				out = append(out, o.Raw)
			}
		}
	}
	switch el.Tag {
	case "CertificateValues":
		if cs, err := parseEncapsulatedCertsOpts(el, allowLegacy); err == nil {
			for _, c := range cs {
				out = append(out, c.Raw)
			}
		}
	case "RevocationValues":
		if rs, os, err := parseEncapsulatedRevocationOpts(el, allowLegacy); err == nil {
			addRev(rs, os)
		}
	case "TimeStampValidationData":
		if cv := xadesChildOpts(el, "CertificateValues", allowLegacy); cv != nil {
			if cs, err := parseEncapsulatedCertsOpts(cv, allowLegacy); err == nil {
				for _, c := range cs {
					out = append(out, c.Raw)
				}
			}
		}
		if rv := xadesChildOpts(el, "RevocationValues", allowLegacy); rv != nil {
			if rs, os, err := parseEncapsulatedRevocationOpts(rv, allowLegacy); err == nil {
				addRev(rs, os)
			}
		}
	}
	return out
}

// revInstance is one authenticated, in-scope revocation status instance selected for the validation
// time sliding process.
type revInstance struct {
	issuance   time.Time // thisUpdate (CRL) / thisUpdate (OCSP)
	nextUpdate time.Time
	revoked    bool
	revTime    time.Time
	revReason  int                     // RFC 5280 reason code when revoked (0 = unspecified/absent); used by the chain model (§5.6.2.2 step 2b)
	sigAlg     x509.SignatureAlgorithm // algorithm the issuer used to sign this revocation data (§5.6.2.2 step 2d)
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
		in := revInstance{issuance: crl.ThisUpdate, nextUpdate: crl.NextUpdate, sigAlg: crl.SignatureAlgorithm}
		for _, e := range crl.RevokedCertificateEntries {
			if e.SerialNumber.Cmp(cert.SerialNumber) == 0 {
				in.revoked, in.revTime, in.revReason = true, e.RevocationTime, e.ReasonCode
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
		if !authorizedOCSPResponder(r, issuer, crls, ocsps, control) {
			continue // unauthorized, expired, or revoked delegated responder (RFC 6960 §4.2.2.2)
		}
		if r.SerialNumber == nil || r.SerialNumber.Cmp(cert.SerialNumber) != 0 {
			continue
		}
		if !r.ThisUpdate.Before(control) || !poe.hasPOEAtOrBefore(resp.Raw, control) {
			continue
		}
		in := revInstance{issuance: r.ThisUpdate, nextUpdate: r.NextUpdate, sigAlg: r.SignatureAlgorithm}
		if r.Status == ocsp.Revoked {
			in.revoked, in.revTime, in.revReason = true, r.RevokedAt, r.RevocationReason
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
// Step 2d (cryptographic-constraints slide) is applied via slideForCryptoConstraints: a chain
// certificate or its selected revocation data signed with an algorithm past its configured reliability
// sunset (Policy.AlgorithmExpiry) slides control-time back to that sunset. Shell model (step 2b always
// slides on revocation); the chain-model variant is selected by the validation policy.
func (v *Verifier) slideControlTime(chain []*x509.Certificate, poe *poeSet, crls []*x509.RevocationList, ocsps []*ocsp.Response, candidates []*x509.Certificate) (time.Time, bool) {
	control := v.now()
	policy := v.policy()
	// From the certificate issued by the trust anchor (chain[len-2]) down to the leaf (chain[0]); the
	// trust anchor itself (chain[len-1]) is trusted and not revocation-checked.
	for i := len(chain) - 2; i >= 0; i-- {
		cert, issuer := chain[i], chain[i+1]
		insts := selectRevocationForSliding(cert, issuer, crls, ocsps, poe, control)
		// Authenticated indirect CRLs (RFC 5280 §5.2.5/§5.3.3) contribute revoking instances too, so a
		// certificate revoked only via an indirect CRL still slides control-time (and cannot be recovered
		// as if unrevoked).
		insts = append(insts, v.indirectRevInstances(cert, crls, candidates, poe, control)...)
		if len(insts) == 0 {
			return time.Time{}, false // §5.6.2.2 step 2a: no usable revocation data (NO_POE)
		}
		// §5.6.2.2 step 2b: the certificate is marked revoked in some instance → select the latest-issued
		// revoking instance (regardless of reason) and go to step d, bypassing the step-2c freshness check.
		var revoked *revInstance
		for j := range insts {
			if insts[j].revoked && (revoked == nil || insts[j].issuance.After(revoked.issuance)) {
				revoked = &insts[j]
			}
		}
		// The instance the step-2d cryptographic-constraints check applies to is the one driving 2b/2c:
		// the selected revoking instance, else the latest-issued instance overall.
		selected := insts[0]
		for _, in := range insts[1:] {
			if in.issuance.After(selected.issuance) {
				selected = in
			}
		}
		if revoked != nil {
			if t, slide := revocationSlideTime(policy.ValidationModel, insts); slide && t.Before(control) {
				control = t
			}
			selected = *revoked
		} else if !isFresh(selected.issuance, selected.nextUpdate, control) && selected.issuance.Before(control) {
			// §5.6.2.2 step 2c: not revoked → if the latest-issued instance is not fresh at control-time,
			// slide to the earlier of control-time and that instance's issuance time.
			control = selected.issuance
		}
		// §5.6.2.2 step 2d: apply the cryptographic constraints to the certificate and the selected
		// revocation data against control-time, sliding control back to a sunset they no longer meet.
		control = slideForCryptoConstraints(control, cert.SignatureAlgorithm, policy)
		control = slideForCryptoConstraints(control, selected.sigAlg, policy)
	}
	return control, true
}

// revocationSlideTime returns the §5.6.2.2-step-2b control-time slide for a certificate that is revoked
// in some in-scope instance. Under the shell model control slides to the latest-issued revoking
// instance's revocation time. Under the chain model it slides only if SOME revoking instance has a key-
// compromise/unknown reason — and then to the EARLIEST such revocation time, so a later administrative
// revocation cannot mask an earlier compromise — and not at all when every revoking instance is
// administrative (superseded, affiliationChanged, cessationOfOperation, privilegeWithdrawn).
func revocationSlideTime(model ValidationModel, insts []revInstance) (time.Time, bool) {
	if model != ChainModel {
		var latest *revInstance
		for i := range insts {
			if insts[i].revoked && (latest == nil || insts[i].issuance.After(latest.issuance)) {
				latest = &insts[i]
			}
		}
		if latest == nil {
			return time.Time{}, false
		}
		return latest.revTime, true
	}
	var earliest time.Time
	found := false
	for i := range insts {
		if insts[i].revoked && slidesOnRevocation(ChainModel, insts[i].revReason) {
			if !found || insts[i].revTime.Before(earliest) {
				earliest, found = insts[i].revTime, true
			}
		}
	}
	return earliest, found
}

// slidesOnRevocation reports whether validation-time sliding should slide control-time to a
// certificate's revocation time (EN 319 102-1 §5.6.2.2 step 2b). The shell model always slides. The
// chain model slides only when the revocation reason is key compromise or unknown — i.e. NOT one of the
// administrative reasons that leave the key under the owner's control (affiliationChanged, superseded,
// cessationOfOperation, privilegeWithdrawn), for which signatures made before the revocation stay valid.
// An absent/unspecified reason (code 0) is "unknown" and slides (conservative).
func slidesOnRevocation(model ValidationModel, reason int) bool {
	if model != ChainModel {
		return true // shell model: always slide
	}
	switch reason {
	case ocsp.AffiliationChanged, ocsp.Superseded, ocsp.CessationOfOperation, ocsp.PrivilegeWithdrawn:
		return false // administrative revocation: key never out of the owner's control
	default:
		// Every other reason slides (conservative): key/CA/AA compromise, certificateHold (suspension),
		// removeFromCRL, and an absent/unspecified reason (0 = "unknown").
		return true
	}
}

// slideForCryptoConstraints applies EN 319 102-1 §5.6.2.2 step 2d to one signature algorithm: when the
// algorithm has a configured reliability sunset (Policy.AlgorithmExpiry) earlier than control-time —
// i.e. the algorithm was no longer reliable at control-time — control-time slides back to that sunset,
// "the latest time up to which the listed algorithms were all considered reliable". It only ever moves
// control backward (the §5.6.2.2 slide-to-the-past invariant): a sunset at or after control-time
// (algorithm still reliable, or no sunset) leaves control unchanged. The sunset is consulted on the
// combined public-key+digest suite URI and the standalone digest URI, so a sunset configured on either
// component bounds the certificate (consistent with checkCryptoConstraintsAt, which treats t≥sunset as
// the failure boundary; here the strict slide to an earlier sunset is the same boundary, never forward).
func slideForCryptoConstraints(control time.Time, sigAlg x509.SignatureAlgorithm, policy Policy) time.Time {
	for _, uri := range signatureAlgorithmURIs(sigAlg) {
		if sunset, ok := policy.AlgorithmExpiry[uri]; ok && sunset.Before(control) {
			control = sunset
		}
	}
	return control
}

// signatureAlgorithmURIs maps an x509 certificate/CRL/OCSP signature algorithm to the XAdES algorithm
// URIs whose reliability bounds it: the combined public-key+digest suite URI and the standalone digest
// URI, both looked up in Policy.AlgorithmExpiry by the §5.6.2.2 step-2d crypto slide. An algorithm with
// no mapping (e.g. an exotic or unknown one) contributes no constraint — conservative: no slide, which
// can only leave an outcome more INDETERMINATE, never a false PASS.
func signatureAlgorithmURIs(sa x509.SignatureAlgorithm) []AlgorithmID {
	switch sa {
	case x509.SHA1WithRSA:
		return []AlgorithmID{AlgRSASHA1, AlgSHA1}
	case x509.SHA256WithRSA:
		return []AlgorithmID{AlgRSASHA256, AlgSHA256}
	case x509.SHA384WithRSA:
		return []AlgorithmID{AlgRSASHA384, AlgSHA384}
	case x509.SHA512WithRSA:
		return []AlgorithmID{AlgRSASHA512, AlgSHA512}
	case x509.SHA256WithRSAPSS:
		return []AlgorithmID{AlgRSAPSSSHA256, AlgSHA256}
	case x509.SHA384WithRSAPSS:
		return []AlgorithmID{AlgRSAPSSSHA384, AlgSHA384}
	case x509.SHA512WithRSAPSS:
		return []AlgorithmID{AlgRSAPSSSHA512, AlgSHA512}
	case x509.ECDSAWithSHA1:
		return []AlgorithmID{AlgECDSASHA1, AlgSHA1}
	case x509.ECDSAWithSHA256:
		return []AlgorithmID{AlgECDSASHA256, AlgSHA256}
	case x509.ECDSAWithSHA384:
		return []AlgorithmID{AlgECDSASHA384, AlgSHA384}
	case x509.ECDSAWithSHA512:
		return []AlgorithmID{AlgECDSASHA512, AlgSHA512}
	case x509.PureEd25519:
		return []AlgorithmID{AlgEd25519}
	case x509.DSAWithSHA1:
		return []AlgorithmID{AlgDSASHA1, AlgSHA1}
	case x509.DSAWithSHA256:
		return []AlgorithmID{AlgDSASHA256, AlgSHA256}
	default:
		return nil
	}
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
	if v.policy().ValidationModel == ChainModel {
		return v.buildPastChainModel(leaf, union)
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

// unenforcedConstraintOIDs are the X.509 path-constraint extensions that Go's parser PARSES (so they
// never land in UnhandledCriticalExtensions even when critical) but this chain-model validator does NOT
// enforce. A certificate bearing any of them is rejected by chainModelSafe — fail-safe — rather than
// validated with the constraint silently dropped: nameConstraints (RFC 5280 §4.2.1.10) and the policy-
// processing extensions policyConstraints / policyMappings / inhibitAnyPolicy (§4.2.1.11/§4.2.1.5/
// §4.2.1.14). The shell model (x509.Verify) enforces all of these; the chain model must not be weaker.
var unenforcedConstraintOIDs = []asn1.ObjectIdentifier{
	{2, 5, 29, 30}, // nameConstraints
	{2, 5, 29, 36}, // policyConstraints (requireExplicitPolicy / inhibitPolicyMapping)
	{2, 5, 29, 33}, // policyMappings
	{2, 5, 29, 54}, // inhibitAnyPolicy
}

// buildPastChainModel builds a certificate chain for leaf under the CHAIN validity model (EN 319 102-1
// §5.6.2.1 step 2 ii; RFC 5280 §6.1 with the validity model swapped — the German "Kettenmodell"): each
// CA certificate must be valid at the time it ISSUED the certificate below it (the subordinate's
// notBefore), so a chain whose certificate validity windows do not overlap at any single instant (a
// renewed upper CA) is still valid. The leaf's OWN validity is NOT checked here — that is §5.6.2.4 step 7.
//
// SAFETY: Go's crypto/x509 cannot validate a chain under the chain validity model (it bundles the RFC
// 5280 §6.1 structural checks with the shell time model). This builder therefore performs the structural
// checks it CAN do correctly per link — issuer-name chaining, signature, basicConstraints CA + keyUsage
// certSign (via CheckSignatureFrom), pathLenConstraint, and the per-link chain-model validity — and
// FAILS SAFE (returns ok=false ⇒ the §5.6 process keeps its conservative no-chain outcome) for anything
// it cannot process: a certificate carrying a name/policy constraint it does not enforce, or any
// unrecognised critical extension (which would otherwise go unenforced down the chain — see
// chainModelSafe). The final certificate→trust-root link is anchored with x509.Verify at the
// subordinate's notBefore, which applies the root's own constraints to that link; the root is run through
// chainModelSafe too (this validator cannot apply its constraints to the lower certificates).
// Verifier.Intermediates (an opaque CertPool) is not enumerable, so only the `union` slice
// supplies candidate intermediates — a chain that needs a Verifier.Intermediates certificate is not found
// (conservative).
func (v *Verifier) buildPastChainModel(leaf *x509.Certificate, union []*x509.Certificate) ([]*x509.Certificate, bool) {
	var pool []*x509.Certificate
	for _, c := range union {
		if !c.Equal(leaf) {
			pool = append(pool, c)
		}
	}
	chain := []*x509.Certificate{leaf}
	seen := map[string]bool{string(leaf.Raw): true}
	cert := leaf
	for len(chain) <= 16 { // path-length safety bound (defeats a candidate-set cycle)
		if !chainModelSafe(cert) {
			return nil, false
		}
		// Anchor: is `cert` issued DIRECTLY by a configured trust root, valid at cert.NotBefore (the
		// chain-model time at which the root issued cert)? No Intermediates are supplied, so x509.Verify
		// finds only the cert→root link, validating the root's structural role + validity at that time.
		if chains, err := cert.Verify(x509.VerifyOptions{
			Roots:       v.Roots,
			CurrentTime: cert.NotBefore,
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}); err == nil && len(chains) > 0 {
			root := chains[0][len(chains[0])-1]
			if !chainModelSafe(root) {
				return nil, false // the root carries constraints this validator cannot apply down the chain
			}
			if !root.Equal(cert) {
				chain = append(chain, root)
			}
			if !pathLenOK(chain) {
				return nil, false
			}
			return chain, true
		}
		issuer := findChainModelIssuer(cert, pool, seen)
		if issuer == nil {
			return nil, false
		}
		chain = append(chain, issuer)
		seen[string(issuer.Raw)] = true
		cert = issuer
	}
	return nil, false
}

// findChainModelIssuer returns the candidate certificate that issued cert under the chain model: its
// subject is cert's issuer, it was VALID at cert.notBefore (the time it issued cert), and it signed cert
// as a CA with certSign key usage (CheckSignatureFrom). Loop-protected via seen.
func findChainModelIssuer(cert *x509.Certificate, pool []*x509.Certificate, seen map[string]bool) *x509.Certificate {
	for _, cand := range pool {
		if seen[string(cand.Raw)] || !bytes.Equal(cert.RawIssuer, cand.RawSubject) {
			continue
		}
		if cert.NotBefore.Before(cand.NotBefore) || cert.NotBefore.After(cand.NotAfter) {
			continue // the issuer was not valid when it issued cert (chain-model validity)
		}
		if cert.CheckSignatureFrom(cand) != nil {
			continue // signature / basicConstraints CA / keyUsage certSign
		}
		return cand
	}
	return nil
}

// chainModelSafe reports whether buildPastChainModel can SAFELY validate cert: it carries no path
// constraint this validator does not enforce. Two categories are rejected: (1) any critical extension
// Go's parser did not handle (UnhandledCriticalExtensions), and (2) any name/policy constraint Go PARSES
// but this validator does not enforce (unenforcedConstraintOIDs) — these are scanned by OID because,
// being parsed, they are absent from UnhandledCriticalExtensions (the same reason the explicit scan is
// load-bearing for nameConstraints, including directoryName forms Go drops). Rejecting is fail-safe: the
// §5.6 process keeps its conservative no-chain outcome rather than validating with a constraint dropped.
func chainModelSafe(cert *x509.Certificate) bool {
	if len(cert.UnhandledCriticalExtensions) > 0 {
		return false
	}
	for _, ext := range cert.Extensions {
		for _, oid := range unenforcedConstraintOIDs {
			if ext.Id.Equal(oid) {
				return false
			}
		}
	}
	return true
}

// pathLenOK enforces the basicConstraints pathLenConstraint along chain (leaf first, root last): a CA
// with pathLen=k permits at most k intermediate CA certificates between it and the leaf. Self-issued
// intermediates are counted too (a conservative over-count — it can only reject, never wrongly accept).
func pathLenOK(chain []*x509.Certificate) bool {
	for i := 1; i < len(chain); i++ { // chain[0] is the leaf; chain[1..] are CAs
		ca := chain[i]
		if ca.BasicConstraintsValid && (ca.MaxPathLen > 0 || ca.MaxPathLenZero) {
			if intermediatesBelow := i - 1; intermediatesBelow > ca.MaxPathLen {
				return false
			}
		}
	}
	return true
}

// pastCertificateValidation runs the EN 319 102-1 §5.6.2.1 process: build a chain at a past date in
// the validity intersection (no revocation, no sunset), then slide control-time. Returns the chain and
// the calculated validation time, or ok=false (NO_CERTIFICATE_CHAIN_FOUND / NO_POE).
func (v *Verifier) pastCertificateValidation(ctx *ltaContext) ([]*x509.Certificate, time.Time, bool) {
	chain, ok := v.buildPastChain(ctx.leaf, ctx.union)
	if !ok {
		return nil, time.Time{}, false
	}
	control, ok := v.slideControlTime(chain, ctx.poe, ctx.crls, ctx.ocsps, ctx.union)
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

// pastSignatureValidation runs the EN 319 102-1 §5.6.2.4 past signature validation building block: it
// confirms the issuer was reliable when the revocation data was used (step 1), runs past certificate
// validation (step 2), and — when a proof of existence of the signature value precedes the resulting
// validation time — applies the step-3 branches for the recoverable current-time sub-indications: the
// OUT_OF_BOUNDS family, REVOKED_NO_POE / REVOCATION_OUT_OF_BOUNDS_NO_POE, REVOKED_CA_NO_POE (with the
// step-3a CA-revocation-POE requirement enforced by sliding) and a suspended TRY_LATER. It recovers to
// PASSED when best-signature-time falls within the signing certificate's validity, returns FAILED/
// NOT_YET_VALID when it predates the certificate's issuance, or downgrades to OUT_OF_BOUNDS_NOT_REVOKED
// after expiry (step 3c). A non-fresh TRY_LATER (the step-5 freshness case) is returned unchanged.
func (v *Verifier) pastSignatureValidation(currentSub SubIndication, ctx *ltaContext) (Indication, SubIndication) {
	ind, sub, _ := v.pastSignatureValidationWithChain(currentSub, ctx)
	return ind, sub
}

func (v *Verifier) pastSignatureValidationWithChain(currentSub SubIndication, ctx *ltaContext) (Indication, SubIndication, []*x509.Certificate) {
	// §5.6.2.4 step 2: past certificate validation. On failure, return the current-time status (step 2
	// returns "the current time status and sub-indication with an explanation of the failure").
	chain, validationTime, ok := v.pastCertificateValidation(ctx)
	if !ok {
		return Indeterminate, currentSub, nil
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
		return Indeterminate, currentSub, nil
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
			return Failed, NotYetValid, nil // §5.6.2.4 step 3a — pre-empts step 7
		case ctx.bestSig.After(ctx.leaf.NotAfter):
			// On the after-expiry path the two branches differ: the REVOKED / REVOCATION_OUT_OF_BOUNDS
			// branch downgrades to OUT_OF_BOUNDS_NOT_REVOKED (step 3c) — "known not revoked, but out of
			// bounds" — whereas the OUT_OF_BOUNDS branch has no step 3c and keeps its current status.
			if currentSub == RevocationOutOfBoundsNoPOE || currentSub == RevokedNoPOE {
				return Indeterminate, OutOfBoundsNotRevoked, nil
			}
			return Indeterminate, currentSub, nil
		}
		// §5.6.2.4 step 3b → step 7: return the held sig_cert_revocation_poe-status.
		if sigCertStatus != NoSubIndication {
			return Indeterminate, sigCertStatus, nil
		}
		return Passed, NoSubIndication, chain
	case TryLater:
		// §5.6.2.4 distinguishes the two TRY_LATER causes by re-reading the leaf's status at current time:
		switch certRevocationStatus(ctx.leaf, issuer, ctx.crls, ctx.ocsps, v.now()) {
		case revOnHold:
			// SUSPENDED (certificateHold) → step 3, treated like REVOKED_NO_POE. Sliding slid control-time
			// to the suspension time and the step-3 POE guard requires the signature to predate it.
			switch {
			case ctx.bestSig.Before(ctx.leaf.NotBefore):
				return Failed, NotYetValid, nil
			case ctx.bestSig.After(ctx.leaf.NotAfter):
				return Indeterminate, OutOfBoundsNotRevoked, nil
			}
		case revStale:
			// NON-FRESH (good but stale at current time) → §5.6.2.4 step 5: re-run the §5.2.5 freshness
			// checker at best-signature-time (the earliest proven-existence time). certRevocationStatus
			// returns revGood when the data is good AND fresh at that earlier time. The step-3 POE guard
			// above already proved the signature value existed at/before the slid control-time, so a later
			// revocation absent from the stale data cannot apply.
			if certRevocationStatus(ctx.leaf, issuer, ctx.crls, ctx.ocsps, ctx.bestSig) != revGood {
				return Indeterminate, currentSub, nil
			}
		default:
			return Indeterminate, currentSub, nil
		}
		// §5.6.2.4 step 7.
		if sigCertStatus != NoSubIndication {
			return Indeterminate, sigCertStatus, nil
		}
		return Passed, NoSubIndication, chain
	case RevokedCANoPOE:
		// §5.6.2.4 step 3 REVOKED_CA branch. The step-3a requirement — a POE for the signer's revocation
		// data at or before the CA's revocation time — is satisfied by past certificate validation, with
		// the soundness argument differing by validity model:
		//   - Shell model (default): validation-time sliding ALWAYS slides control-time to (at most) the
		//     revoked CA's revocation time, and the leaf step of the slide selected the leaf's revocation
		//     data only because that data had a POE ≤ control (≤ the CA's revocation time). So reaching
		//     here means the leaf's good status was asserted before the CA was revoked — a CRL forged with
		//     the compromised CA key after the revocation has no POE that early.
		//   - Chain model: an administrative-reason CA revocation does NOT slide (slidesOnRevocation), so
		//     control is not bounded by the CA's revocation time and a later leaf CRL can be accepted. That
		//     is sound precisely BECAUSE the non-sliding reasons (affiliationChanged, superseded,
		//     cessationOfOperation, privilegeWithdrawn) are exactly the ones whose premise is that the CA
		//     key was never compromised — so a post-revocation leaf CRL is not attacker-forgeable. A
		//     compromise/unknown CA revocation DOES slide, falling back to the shell argument above.
		// Within the signing certificate's validity → recover (step 3a-i → step 7); otherwise →
		// OUT_OF_BOUNDS_NOT_REVOKED (step 3a-ii; this branch has no NOT_YET_VALID sub-case).
		if ctx.bestSig.Before(ctx.leaf.NotBefore) || ctx.bestSig.After(ctx.leaf.NotAfter) {
			return Indeterminate, OutOfBoundsNotRevoked, nil
		}
		if sigCertStatus != NoSubIndication {
			return Indeterminate, sigCertStatus, nil
		}
		return Passed, NoSubIndication, chain
	default:
		return Indeterminate, currentSub, nil
	}
}

// ltaRecoverable reports whether the §5.6 process can improve a §5.5 outcome with this sub-indication:
// the OUT_OF_BOUNDS family (an expired signing certificate, with revocation status unknown or confirmed
// good), REVOCATION_OUT_OF_BOUNDS_NO_POE (the revocation data's issuer expired), REVOKED_NO_POE /
// REVOKED_CA_NO_POE (the signing certificate / a CA revoked), TRY_LATER (a suspended signing
// certificate), and CRYPTO_CONSTRAINTS_FAILURE_NO_POE — all recovered via the §5.6.2.4 step-3/step-4
// branches. A TRY_LATER from non-fresh revocation data enters the process but is not recovered here
// (the step-5 freshness case; see pastSignatureValidation).
func ltaRecoverable(sub SubIndication) bool {
	switch sub {
	case OutOfBoundsNoPOE, OutOfBoundsNotRevoked, RevocationOutOfBoundsNoPOE, RevokedNoPOE,
		RevokedCANoPOE, TryLater, CryptoConstraintsFailureNoPOE:
		return true
	default:
		return false
	}
}

// validateArchival runs the EN 319 102-1 §5.6 validation process for Signatures providing Long
// Term Availability and Integrity of Validation Material. It starts from the §5.5 result
// (validateWithTime) and, when that is an INDETERMINATE outcome a proof of existence can resolve,
// builds a POE set from the signature's TSA-trusted archive timestamps and runs past signature
// validation (§5.6.2.4) — recovering, in particular, a signature whose signing certificate has expired
// but which is proven (by the archive-timestamp POE chain plus historical revocation data) to have
// been valid and non-revoked while it still existed. It never turns a TOTAL-FAILED, or a
// non-recoverable INDETERMINATE, into TOTAL-PASSED. It is the building block behind
// Validate(…, ProcessArchival).
func (v *Verifier) validateArchival(doc *etree.Document, sigEl *etree.Element) *ValidationReport {
	sig, failRep := v.parseAndCheckBasicInput(doc, sigEl)
	if failRep != nil {
		return failRep
	}
	rep, sig := v.validateWithTimeChecked(doc, sigEl, sig) // §5.6.3 step 3 = the §5.5 process
	if rep.Indication == Passed {
		return rep // §5.6.3 step 3: PASSED with no constraint mandating LTA-attribute validation
	}
	if rep.Indication != Indeterminate || !ltaRecoverable(rep.SubIndication) {
		return rep
	}
	ctx, ok := v.buildLTAContextParsed(doc, sigEl, sig, rep.SigningCert)
	if !ok {
		return rep // no LTA material / no TSA trust / no verified signing cert — only the §5.5 result is available
	}
	rep.BestSignatureTime, rep.HasBestSignatureTime = ctx.bestSig, true
	// §5.6.2.4 step 4: CRYPTO_CONSTRAINTS_FAILURE_NO_POE recovers when a POE places the signature value
	// before the algorithm's sunset (the POE may be earlier than best-signature-time — e.g. an archive
	// timestamp's — so §5.6 can recover where §5.5 could not).
	if rep.SubIndication == CryptoConstraintsFailureNoPOE {
		if sig != nil && ctx.poe.hasSig && v.checkCryptoConstraintsAt(sigEl, sig.SignedInfo, ctx.poe.sig) == nil {
			rep.Indication, rep.SubIndication = Passed, NoSubIndication
			if rep.Chain == nil {
				if chain, _, ok := v.pastCertificateValidation(ctx); ok {
					rep.Chain = chain
				}
			}
		}
		v.applyPostRecoverySAV(rep, sigEl, ctx.bestSig)
		return rep
	}
	// §5.6.3 steps 6, 7: past signature validation with the accumulated POEs and best-signature-time.
	var recoveredChain []*x509.Certificate
	rep.Indication, rep.SubIndication, recoveredChain = v.pastSignatureValidationWithChain(rep.SubIndication, ctx)
	if rep.Indication == Passed {
		rep.Chain = recoveredChain
	}
	if rep.Indication == Failed {
		rep.XAdES, rep.SigningCert, rep.Chain = nil, nil, nil
	}
	// §5.6.3 steps 8-10 (SAV): time-stamp delay + baseline must hold for a recovery to reach PASSED.
	v.applyPostRecoverySAV(rep, sigEl, ctx.bestSig)
	return rep
}
