package xmldsig

import (
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/beevik/etree"
	"golang.org/x/crypto/ocsp"
)

// XAdESResult reports what a successful XAdES verification established, on top of the core
// XML-DSig Result.
type XAdESResult struct {
	*Result
	QualifyingProperties *Element
	SignedProperties     *Element
	SigningTime          time.Time // parsed xades:SigningTime, if present
	HasSigningTime       bool
	SignaturePolicy      *ParsedSignaturePolicy // nil for BES (no SignaturePolicyIdentifier)
	SignatureTimeStamps  []*TimeStampInfo       // validated SignatureTimeStamp tokens (XAdES-T)
	DataObjectTimeStamps []*TimeStampInfo       // validated All/Individual data-object timestamps
	CertificateRefs      []*CertificateRef      // CompleteCertificateRefs (XAdES-C)
	RevocationRefs       []*RevocationRef       // CompleteRevocationRefs (XAdES-C)
	XTimeStamps          []*TimeStampInfo       // SigAndRefs/RefsOnly timestamps (XAdES-X)
	EmbeddedCertificates []*x509.Certificate    // CertificateValues (XAdES B-LT)
	EmbeddedCRLs         []*x509.RevocationList // RevocationValues/CRLValues (XAdES B-LT)
	EmbeddedOCSPs        []*ocsp.Response       // RevocationValues/OCSPValues (XAdES B-LT)
	ArchiveTimeStamps    []*TimeStampInfo       // validated xadesv141:ArchiveTimeStamp tokens (XAdES B-LTA)
	// TimeStampValidationData holds each xadesv141:TimeStampValidationData property's parsed
	// validation material for the signature's timestamps (XAdES B-LTA).
	TimeStampValidationData []*TimeStampValidationDataInfo
}

// ParsedSignaturePolicy is the SignaturePolicyIdentifier extracted from an EPES signature. The
// properties are signed (inside SignedProperties), so these values are trusted content.
type ParsedSignaturePolicy struct {
	Implied      bool
	Identifier   string
	Transforms   []Transform // ds:Transforms applied to the policy document before hashing
	DigestMethod AlgorithmID
	DigestValue  []byte
	SPURI        string
}

// VerifyXAdES performs core XML-DSig validation and then the XAdES-BES/EPES obligations: it
// confirms SignedProperties is signed (INV-XADES-SIGNEDPROPS-COVERED) and that the
// SigningCertificate(V2) binds the certificate that actually verified the signature
// (INV-XADES-SIGNINGCERT-BINDING). It requires certificate-chain trust so a signing certificate
// is established (EN 319 132-1 Annex G.2.2).
func (v *Verifier) VerifyXAdES(doc *Document, sigEl *Element) (*XAdESResult, error) {
	return v.verifyXAdES(etreeDoc(doc), etreeEl(sigEl))
}

// verifyXAdES is the etree-level core of VerifyXAdES, reused by the §5.3/§5.5/§5.6 validation
// processes (validateBasic etc.).
func (v *Verifier) verifyXAdES(doc *etree.Document, sigEl *etree.Element) (*XAdESResult, error) {
	if err := checkVerificationDocument(doc); err != nil {
		return nil, err
	}
	// The signing certificate's chain is validated against the union of KeyInfo, SigningCertificate
	// and the embedded CertificateValues (EN 319 102-1 §5.2.6 "Other Certificates") — a B-LT
	// signature may carry CA certificates only in CertificateValues, not in ds:KeyInfo.
	union, err := certificateValueUnion(sigEl)
	if err != nil {
		return nil, err
	}
	res, err := v.verify(doc, sigEl, union)
	if err != nil {
		// A chain-only failure carries a partial result (references + signature value validated). The
		// XAdES element invariants must still hold for a §5.5/§5.6 recovery to be able to reach PASSED:
		// a structurally-invalid XAdES signature (uncovered SignedProperties, mismatched signing-cert
		// binding, wrong Target) is malformed and not recoverable, so its error dominates the chain
		// status. If the structure is sound, the (recoverable) chain error is returned unchanged.
		if res != nil {
			qp, sp, serr := v.checkXAdESStructure(res, sigEl)
			if serr != nil {
				return nil, serr
			}
			material, merr := v.timestampValidationMaterial(sigEl)
			if merr != nil {
				return nil, merr
			}
			out := &XAdESResult{Result: res, QualifyingProperties: wrapEl(qp), SignedProperties: wrapEl(sp)}
			if terr := v.verifyTimeStamps(doc, sp, qp, out, material); terr != nil {
				return nil, terr
			}
		}
		return nil, err
	}
	qp, sp, err := v.checkXAdESStructure(res, sigEl)
	if err != nil {
		return nil, err
	}

	out := &XAdESResult{Result: res, QualifyingProperties: wrapEl(qp), SignedProperties: wrapEl(sp)}
	if ssp := xadesChild(sp, "SignedSignatureProperties"); ssp != nil {
		if st := xadesChild(ssp, "SigningTime"); st != nil {
			t, err := time.Parse(time.RFC3339, strings.TrimSpace(st.Text()))
			if err != nil {
				return nil, fmt.Errorf("xmldsig: SigningTime %q: %w", st.Text(), err)
			}
			out.SigningTime, out.HasSigningTime = t, true
		}
		policy, err := parseSignaturePolicy(ssp)
		if err != nil {
			return nil, err
		}
		out.SignaturePolicy = policy
	}

	if req := v.RequireSignaturePolicy; req != nil {
		if req.ID == "" {
			return nil, errors.New("xmldsig: RequireSignaturePolicy.ID must be set")
		}
		p := out.SignaturePolicy
		if p == nil || p.Implied || p.Identifier != req.ID {
			return nil, fmt.Errorf("xmldsig: required signature policy %q not satisfied", req.ID)
		}
		if req.Document != nil {
			if err := verifySignaturePolicyHash(p, req.Document, v.policy()); err != nil {
				return nil, err
			}
		}
	}
	if err := validateDataObjectReferences(res.Signature, sp); err != nil {
		return nil, err
	}
	material, err := v.timestampValidationMaterial(sigEl)
	if err != nil {
		return nil, err
	}
	if err := v.verifyTimeStamps(doc, sp, qp, out, material); err != nil {
		return nil, err
	}
	if usp := xadesChild(xadesChild(qp, "UnsignedProperties"), "UnsignedSignatureProperties"); usp != nil {
		certRefs, revRefs, err := parseCompleteRefs(usp)
		if err != nil {
			return nil, err
		}
		out.CertificateRefs, out.RevocationRefs = certRefs, revRefs

		certs, err := parseCertificateValues(usp)
		if err != nil {
			return nil, err
		}
		crls, ocsps, err := parseRevocationValues(usp)
		if err != nil {
			return nil, err
		}
		out.EmbeddedCertificates, out.EmbeddedCRLs, out.EmbeddedOCSPs = certs, crls, ocsps
		if err := validateRefValueConsistency(out); err != nil {
			return nil, err
		}

		tsvd, err := parseTimeStampValidationData(usp)
		if err != nil {
			return nil, err
		}
		out.TimeStampValidationData = tsvd
	}
	return out, nil
}

// checkXAdESStructure verifies the XAdES element invariants that do not depend on certificate-chain
// trust: the QualifyingProperties exist and @Target names this signature, a SignedProperties exists
// and is covered by a SignedProperties-typed reference (INV-XADES-SIGNEDPROPS-COVERED), and the
// SigningCertificate property binds the certificate that verified (INV-XADES-SIGNINGCERT-BINDING). It
// runs on both the success and the chain-failure paths of VerifyXAdES so a recovery cannot skip them.
func (v *Verifier) checkXAdESStructure(res *Result, sigEl *etree.Element) (*etree.Element, *etree.Element, error) {
	qp := findQualifyingProperties(sigEl)
	if qp == nil {
		return nil, nil, errors.New("xmldsig: not a XAdES signature (no QualifyingProperties)")
	}
	// QualifyingProperties/@Target must name the containing signature. @Target is not itself
	// signed, so confirming it matches blocks relocating a QP authored for another signature.
	if target, sigID := qp.SelectAttrValue(attrTarget, ""), sigEl.SelectAttrValue(attrID, ""); sigID == "" || target != "#"+sigID {
		return nil, nil, fmt.Errorf("xmldsig: QualifyingProperties/@Target %q does not match signature Id %q", target, sigID)
	}
	sp := xadesChild(qp, "SignedProperties")
	if sp == nil {
		return nil, nil, errors.New("xmldsig: QualifyingProperties has no SignedProperties")
	}
	if !signedPropertiesCovered(res, sp) {
		return nil, nil, fmt.Errorf("xmldsig: SignedProperties not covered by a %q reference (INV-XADES-SIGNEDPROPS-COVERED)", XAdESSignedPropertiesType)
	}
	if err := checkSigningCertificateBinding(sp, res.SigningCert, v.policy()); err != nil {
		return nil, nil, err
	}
	return qp, sp, nil
}

// verifyTimeStamps validates the signed data-object timestamps (in SignedDataObjectProperties)
// and the unsigned SignatureTimeStamps (in UnsignedSignatureProperties), checking each token's
// CMS signature, message imprint (INV-TS-IMPRINT), and — for SignatureTimeStamps — that the
// signing certificate was valid at the timestamp's genTime (EN 319 132-1 Annex G.2.2).
//
// A SignatureTimeStamp that fails to validate (bad imprint, untrusted TSA, missing timeStamping EKU)
// fails the whole verification rather than being silently dropped. This is DELIBERATELY stricter than
// §5.5.4 step 3b's "remove the token from the set" — a tampered or forged timestamp is an integrity
// signal a relying party must see, not ignore (see TestXAdESSignatureTimeStampImprintMismatch,
// TestXAdESTSATrust, TestXAdESTimeStampRequiresTimeStampingEKU). The step-3b "remove from set" semantics
// for the best-signature-time COMPUTATION live where they belong, in bestSignatureTime, which skips a
// token it cannot validate; this strict rejection never produces a false PASS.
func (v *Verifier) timestampValidationMaterial(sigEl *etree.Element) (timestampValidationMaterial, error) {
	material := timestampValidationMaterial{
		CRLs:  append([]*x509.RevocationList(nil), v.CRLs...),
		OCSPs: append([]*ocsp.Response(nil), v.OCSPResponses...),
	}
	usp := xadesChild(xadesChild(findQualifyingProperties(sigEl), "UnsignedProperties"), "UnsignedSignatureProperties")
	if usp == nil {
		return material, nil
	}
	certs, err := parseCertificateValues(usp)
	if err != nil {
		return material, err
	}
	material.Intermediates = append(material.Intermediates, certs...)
	crls, ocsps, err := parseRevocationValues(usp)
	if err != nil {
		return material, err
	}
	material.CRLs = append(material.CRLs, crls...)
	material.OCSPs = append(material.OCSPs, ocsps...)
	tsvd, err := parseTimeStampValidationData(usp)
	if err != nil {
		return material, err
	}
	for _, vd := range tsvd {
		material.Intermediates = append(material.Intermediates, vd.Certificates...)
		material.CRLs = append(material.CRLs, vd.CRLs...)
		material.OCSPs = append(material.OCSPs, vd.OCSPs...)
	}
	return material, nil
}

func (v *Verifier) verifyTimeStamps(doc *etree.Document, sp, qp *etree.Element, out *XAdESResult, material timestampValidationMaterial) error {
	res := out.Result
	policy := v.policy()

	if sdop := xadesChild(sp, "SignedDataObjectProperties"); sdop != nil {
		for _, tsEl := range xadesChildren(sdop, "AllDataObjectsTimeStamp") {
			info, err := v.verifyDataObjectTimeStamp(doc, res, tsEl, nil, material)
			if err != nil {
				return err
			}
			out.DataObjectTimeStamps = append(out.DataObjectTimeStamps, info)
		}
		for _, tsEl := range xadesChildren(sdop, "IndividualDataObjectsTimeStamp") {
			includeIDs, err := timeStampIncludeIDs(tsEl)
			if err != nil {
				return err
			}
			info, err := v.verifyDataObjectTimeStamp(doc, res, tsEl, includeIDs, material)
			if err != nil {
				return err
			}
			out.DataObjectTimeStamps = append(out.DataObjectTimeStamps, info)
		}
	}

	if usp := xadesChild(xadesChild(qp, "UnsignedProperties"), "UnsignedSignatureProperties"); usp != nil {
		for _, tsEl := range xadesChildren(usp, "SignatureTimeStamp") {
			c14n, prefixes, err := timestampC14N(tsEl, policy)
			if err != nil {
				return err
			}
			input, err := signatureTimeStampInput(doc, res.Signature, c14n, prefixes)
			if err != nil {
				return err
			}
			info, err := verifyTimeStampToken(tsEl, input, policy, v.TSARoots, material)
			if err != nil {
				return fmt.Errorf("xmldsig: SignatureTimeStamp: %w", err)
			}
			// The signing certificate must have been valid when the signature was timestamped (Annex
			// G.2.2). A timestamp BEFORE the certificate's notBefore is a definitive backdating indicator
			// (the signature provably predates its own certificate) — surfaced specifically so the SVA
			// layer reports FAILED/NOT_YET_VALID rather than the generic SIG_CONSTRAINTS_FAILURE. The
			// verifyTimeStampToken already chain-validated the timestamp against TSARoots, so its genTime is
			// trusted evidence for the Annex G.2.2 validity-window check.
			if res.SigningCert != nil {
				if info.Time.Before(res.SigningCert.NotBefore) && v.TSARoots != nil {
					return fmt.Errorf("%w: SignatureTimeStamp time %s", ErrTimestampBeforeIssuance, info.Time)
				}
				if info.Time.Before(res.SigningCert.NotBefore) || info.Time.After(res.SigningCert.NotAfter) {
					return fmt.Errorf("xmldsig: signing certificate not valid at SignatureTimeStamp time %s", info.Time)
				}
			}
			out.SignatureTimeStamps = append(out.SignatureTimeStamps, info)
		}

		// XAdES-X: SigAndRefsTimeStamp / RefsOnlyTimeStamp (V1, TS 101 903 §7.5) and their V2 forms
		// (EN 319 132-1 §A.1.5), each over the SignatureValue (SigAndRefs only) and the reference
		// properties appearing before it in document order (not-distributed, implicit mechanism).
		verifyXTimeStamp := func(name string, covered []string, sigAndRefs bool) error {
			for _, tsEl := range xadesChildren(usp, name) {
				c14n, prefixes, err := timestampC14N(tsEl, policy)
				if err != nil {
					return err
				}
				var input []byte
				if sigAndRefs {
					input, err = sigAndRefsTimeStampInput(doc, res.Signature, usp, tsEl, c14n, prefixes, covered, v.idAttrs())
				} else {
					input, err = refsOnlyTimeStampInput(doc, usp, tsEl, c14n, prefixes, covered, v.idAttrs())
				}
				if err != nil {
					return err
				}
				info, err := verifyTimeStampToken(tsEl, input, policy, v.TSARoots, material)
				if err != nil {
					return fmt.Errorf("xmldsig: %s: %w", name, err)
				}
				out.XTimeStamps = append(out.XTimeStamps, info)
			}
			return nil
		}
		for _, x := range []struct {
			name       string
			covered    []string
			sigAndRefs bool
		}{
			{"SigAndRefsTimeStamp", sigAndRefsCovered, true},
			{"RefsOnlyTimeStamp", refsOnlyCovered, false},
			{"SigAndRefsTimeStampV2", sigAndRefsV2Covered, true},
			{"RefsOnlyTimeStampV2", refsOnlyV2Covered, false},
		} {
			if err := verifyXTimeStamp(x.name, x.covered, x.sigAndRefs); err != nil {
				return err
			}
		}

		// XAdES B-LTA: each ArchiveTimeStamp covers the whole signature up to (excluding) itself
		// (EN 319 132-1 §5.5.2.3), so a chain is validated against monotonically growing prefixes.
		// Iterate in document order (not by namespace group) so out.ArchiveTimeStamps is chain-ordered.
		for _, tsEl := range usp.ChildElements() {
			if ns := tsEl.NamespaceURI(); tsEl.Tag != "ArchiveTimeStamp" || (ns != NamespaceXAdES && ns != NamespaceXAdES141) {
				continue
			}
			c14n, prefixes, err := timestampC14N(tsEl, policy)
			if err != nil {
				return err
			}
			input, err := archiveTimeStampInput(doc, res.Signature, qp, usp, tsEl, c14n, prefixes, v.idAttrs())
			if err != nil {
				return err
			}
			info, err := verifyTimeStampToken(tsEl, input, policy, v.TSARoots, material)
			if err != nil {
				return fmt.Errorf("xmldsig: ArchiveTimeStamp: %w", err)
			}
			out.ArchiveTimeStamps = append(out.ArchiveTimeStamps, info)
		}
	}
	return nil
}

// verifyDataObjectTimeStamp validates one data-object timestamp over its covered references
// (includeIDs nil ⇒ all non-SignedProperties references).
func (v *Verifier) verifyDataObjectTimeStamp(doc *etree.Document, res *Result, tsEl *etree.Element, includeIDs map[string]bool, material timestampValidationMaterial) (*TimeStampInfo, error) {
	input, err := dataObjectsTimeStampInput(doc, res.Signature, v.idAttrs(), includeIDs)
	if err != nil {
		return nil, err
	}
	info, err := verifyTimeStampToken(tsEl, input, v.policy(), v.TSARoots, material)
	if err != nil {
		return nil, fmt.Errorf("xmldsig: data-object timestamp: %w", err)
	}
	return info, nil
}

// timeStampIncludeIDs reads the ds:Reference Ids an IndividualDataObjectsTimeStamp's Include
// elements point to.
func timeStampIncludeIDs(tsEl *etree.Element) (map[string]bool, error) {
	ids := map[string]bool{}
	for _, inc := range xadesChildren(tsEl, "Include") {
		id, err := objectReferenceTarget(inc.SelectAttrValue(attrURI, ""))
		if err != nil {
			return nil, err
		}
		ids[id] = true
	}
	if len(ids) == 0 {
		return nil, errors.New("xmldsig: IndividualDataObjectsTimeStamp has no Include")
	}
	return ids, nil
}

// parseSignaturePolicy extracts the SignaturePolicyIdentifier from SignedSignatureProperties,
// or returns (nil, nil) if absent (a BES signature).
func parseSignaturePolicy(ssp *etree.Element) (*ParsedSignaturePolicy, error) {
	spi := xadesChild(ssp, "SignaturePolicyIdentifier")
	if spi == nil {
		return nil, nil
	}
	if xadesChild(spi, "SignaturePolicyImplied") != nil {
		return &ParsedSignaturePolicy{Implied: true}, nil
	}
	id := xadesChild(spi, "SignaturePolicyId")
	if id == nil {
		return nil, errors.New("xmldsig: SignaturePolicyIdentifier has neither SignaturePolicyId nor SignaturePolicyImplied")
	}
	p := &ParsedSignaturePolicy{}
	if sigPolID := xadesChild(id, "SigPolicyId"); sigPolID != nil {
		if ident := xadesChild(sigPolID, "Identifier"); ident != nil {
			p.Identifier = strings.TrimSpace(ident.Text())
		}
	}
	if tsEl := childElem(id, NamespaceDS, elemTransforms); tsEl != nil {
		p.Transforms = parseTransformsElement(tsEl)
	}
	if hash := xadesChild(id, "SigPolicyHash"); hash != nil {
		if dm := childElem(hash, NamespaceDS, elemDigestMethod); dm != nil {
			p.DigestMethod = AlgorithmID(dm.SelectAttrValue(attrAlgorithm, ""))
		}
		if dv := childElem(hash, NamespaceDS, elemDigestValue); dv != nil {
			val, err := decodeBase64(dv.Text())
			if err != nil {
				return nil, fmt.Errorf("xmldsig: SigPolicyHash value: %w", err)
			}
			p.DigestValue = val
		}
	}
	if quals := xadesChild(id, "SigPolicyQualifiers"); quals != nil {
		if q := xadesChild(quals, "SigPolicyQualifier"); q != nil {
			if spuri := xadesChild(q, "SPURI"); spuri != nil {
				p.SPURI = strings.TrimSpace(spuri.Text())
			}
		}
	}
	return p, nil
}

// validateDataObjectReferences confirms every DataObjectFormat/@ObjectReference and
// CommitmentTypeIndication/ObjectReference resolves to a ds:Reference Id in this signature
// (well-formedness: a XAdES property must annotate a real signed data object).
func validateDataObjectReferences(sig *Signature, sp *etree.Element) error {
	sdop := xadesChild(sp, "SignedDataObjectProperties")
	if sdop == nil {
		return nil
	}
	refIDs := map[string]bool{}
	for _, r := range sig.SignedInfo.References {
		if r.Id != "" {
			refIDs[r.Id] = true
		}
	}
	check := func(ref string) error {
		target, err := objectReferenceTarget(ref)
		if err != nil {
			return err
		}
		if !refIDs[target] {
			return fmt.Errorf("xmldsig: ObjectReference %q does not resolve to a signed ds:Reference", ref)
		}
		return nil
	}
	for _, dof := range xadesChildren(sdop, "DataObjectFormat") {
		if err := check(dof.SelectAttrValue("ObjectReference", "")); err != nil {
			return err
		}
	}
	for _, cti := range xadesChildren(sdop, "CommitmentTypeIndication") {
		for _, or := range xadesChildren(cti, "ObjectReference") {
			if err := check(strings.TrimSpace(or.Text())); err != nil {
				return err
			}
		}
	}
	return nil
}

// signedPropertiesCovered reports whether one of the validated references both carries the
// SignedProperties Type and resolved to the exact SignedProperties element (so its digest was
// checked over that element by core validation).
func signedPropertiesCovered(res *Result, sp *etree.Element) bool {
	for _, vr := range res.References {
		if vr.Reference.Type == XAdESSignedPropertiesType && etreeEl(vr.Element) == sp {
			return true
		}
	}
	return false
}

// verifySignaturePolicyHash checks the EPES SigPolicyHash against the caller's trusted policy
// document: the signed DigestValue must equal digest(DigestMethod, doc). The DigestMethod is signed
// content but still held to the policy digest allow-list, so a weak SigPolicyHash (e.g. SHA-1) is not
// honored under a strict policy. Declared ds:Transforms are NOT applied here — the caller supplies the
// octets the hash is computed over (see SignaturePolicyRequirement.Document); when transforms are present
// and the supplied octets are untransformed the digests simply will not match (a safe false-reject).
func verifySignaturePolicyHash(p *ParsedSignaturePolicy, doc []byte, policy Policy) error {
	if p.DigestMethod == "" || len(p.DigestValue) == 0 {
		return errors.New("xmldsig: signature policy has no SigPolicyHash to verify against the supplied policy document")
	}
	if !policy.Digest[p.DigestMethod] {
		return fmt.Errorf("%w: SigPolicyHash %q", ErrAlgorithmNotAllowed, p.DigestMethod)
	}
	sum, err := digest(p.DigestMethod, doc)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(sum, p.DigestValue) != 1 {
		hint := ""
		if len(p.Transforms) > 0 {
			hint = " (SigPolicyHash declares ds:Transforms; supply the transformed policy octets)"
		}
		return fmt.Errorf("xmldsig: signature policy hash does not match the supplied policy document%s", hint)
	}
	return nil
}

// checkSigningCertificateBinding confirms the first Cert in SigningCertificate(V2) digests the
// certificate that actually verified the signature. The CertDigest lives inside the (signed)
// SignedProperties, so its digest method is trusted content.
func checkSigningCertificateBinding(sp *etree.Element, cert *x509.Certificate, policy Policy) error {
	if cert == nil {
		return errors.New("xmldsig: XAdES verification requires an established signing certificate (use certificate-chain trust)")
	}
	ssp := xadesChild(sp, "SignedSignatureProperties")
	if ssp == nil {
		return errors.New("xmldsig: SignedProperties has no SignedSignatureProperties")
	}
	sc := xadesChild(ssp, "SigningCertificateV2")
	if sc == nil {
		sc = xadesChild(ssp, "SigningCertificate")
	}
	if sc == nil {
		return errors.New("xmldsig: BES SignedProperties has no SigningCertificate(V2) (INV-XADES-SIGNINGCERT-BINDING)")
	}
	certEl := xadesChild(sc, "Cert")
	if certEl == nil {
		return errors.New("xmldsig: SigningCertificate has no Cert")
	}
	cd := xadesChild(certEl, "CertDigest")
	if cd == nil {
		return errors.New("xmldsig: Cert has no CertDigest")
	}
	dmEl := childElem(cd, NamespaceDS, elemDigestMethod)
	dvEl := childElem(cd, NamespaceDS, elemDigestValue)
	if dmEl == nil || dvEl == nil {
		return errors.New("xmldsig: CertDigest missing DigestMethod or DigestValue")
	}
	want, err := decodeBase64(dvEl.Text())
	if err != nil {
		return fmt.Errorf("xmldsig: CertDigest value: %w", err)
	}
	// The CertDigest method is signed content, but the verifier still enforces its digest
	// allow-list so a weak binding (e.g. SHA-1) is not accepted under a strict policy.
	certDigestMethod := AlgorithmID(dmEl.SelectAttrValue(attrAlgorithm, ""))
	if !policy.Digest[certDigestMethod] {
		return fmt.Errorf("%w: SigningCertificate CertDigest %q", ErrAlgorithmNotAllowed, certDigestMethod)
	}
	got, err := digest(certDigestMethod, cert.Raw)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return errors.New("xmldsig: SigningCertificate digest does not match the signing certificate (INV-XADES-SIGNINGCERT-BINDING)")
	}
	return nil
}
