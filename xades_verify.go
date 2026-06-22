package xmldsig

import (
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/beevik/etree"
)

// XAdESResult reports what a successful XAdES verification established, on top of the core
// XML-DSig Result.
type XAdESResult struct {
	*Result
	QualifyingProperties *etree.Element
	SignedProperties     *etree.Element
	SigningTime          time.Time // parsed xades:SigningTime, if present
	HasSigningTime       bool
	SignaturePolicy      *ParsedSignaturePolicy // nil for BES (no SignaturePolicyIdentifier)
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
// is established (docs/spec/xades.md §7).
func (v *Verifier) VerifyXAdES(doc *etree.Document, sigEl *etree.Element) (*XAdESResult, error) {
	res, err := v.Verify(doc, sigEl)
	if err != nil {
		return nil, err
	}
	qp := findQualifyingProperties(sigEl)
	if qp == nil {
		return nil, errors.New("xmldsig: not a XAdES signature (no QualifyingProperties)")
	}
	// QualifyingProperties/@Target must name the containing signature. @Target is not itself
	// signed, so confirming it matches blocks relocating a QP authored for another signature.
	if target, sigID := qp.SelectAttrValue(attrTarget, ""), sigEl.SelectAttrValue(attrID, ""); sigID == "" || target != "#"+sigID {
		return nil, fmt.Errorf("xmldsig: QualifyingProperties/@Target %q does not match signature Id %q", target, sigID)
	}
	sp := xadesChild(qp, "SignedProperties")
	if sp == nil {
		return nil, errors.New("xmldsig: QualifyingProperties has no SignedProperties")
	}
	if !signedPropertiesCovered(res, sp) {
		return nil, fmt.Errorf("xmldsig: SignedProperties not covered by a %q reference (INV-XADES-SIGNEDPROPS-COVERED)", XAdESSignedPropertiesType)
	}
	if err := checkSigningCertificateBinding(sp, res.SigningCert, v.policy()); err != nil {
		return nil, err
	}

	out := &XAdESResult{Result: res, QualifyingProperties: qp, SignedProperties: sp}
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

	if v.RequiredSignaturePolicy != "" {
		p := out.SignaturePolicy
		if p == nil || p.Implied || p.Identifier != v.RequiredSignaturePolicy {
			return nil, fmt.Errorf("xmldsig: required signature policy %q not satisfied", v.RequiredSignaturePolicy)
		}
	}
	if err := validateDataObjectReferences(res.Signature, sp); err != nil {
		return nil, err
	}
	return out, nil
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
		if vr.Reference.Type == XAdESSignedPropertiesType && vr.Element == sp {
			return true
		}
	}
	return false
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
