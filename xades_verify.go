package xmldsig

import (
	"bytes"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/beevik/etree"
	"golang.org/x/crypto/ocsp"
)

// XAdESResult reports what a XAdES verification established, on top of the core XML-DSig Result.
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
	ArchiveTimeStamps    []*TimeStampInfo       // validated ArchiveTimeStamp tokens (XAdES B-LTA)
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
	res, err := v.verifyXAdES(etreeDoc(doc), etreeEl(sigEl))
	if err != nil {
		return nil, err // verifyXAdES may return a verified XAdESResult alongside a trust-only error; VerifyXAdES never does
	}
	return res, nil
}

// verifyXAdES is the etree-level core of VerifyXAdES, checking document bounds before delegating
// to verifyXAdESChecked.
func (v *Verifier) verifyXAdES(doc *etree.Document, sigEl *etree.Element) (*XAdESResult, error) {
	if err := checkVerificationDocument(doc); err != nil {
		return nil, err
	}
	return v.verifyXAdESChecked(doc, sigEl, nil)
}

// verifyXAdESChecked runs core cryptographic verification and all XAdES structural, binding,
// policy, value, and timestamp-imprint checks on an already-bounds-checked document. When all
// cryptographic and XAdES structural/imprint invariants pass and only X.509 CA chain trust or TSA
// chain trust is indeterminate, it returns the populated *XAdESResult alongside the trust error so
// Validate can populate ValidationReport.XAdES and ValidationReport.SigningCert while keeping
// XAdES nil on any cryptographic, structural, or imprint failure.
func (v *Verifier) verifyXAdESChecked(doc *etree.Document, sigEl *etree.Element, parsedSig *Signature) (*XAdESResult, error) {
	policy := v.policy()
	allowLegacy := policy.AllowLegacyXAdES
	// The signing certificate's chain is validated against the union of KeyInfo and the embedded
	// CertificateValues (EN 319 102-1 §5.2.6 "Other Certificates") — a B-LT signature may carry CA
	// certificates only in CertificateValues, not in ds:KeyInfo.
	union, err := certificateValueUnionOpts(sigEl, allowLegacy)
	if err != nil {
		return nil, err
	}
	res, chainErr := v.verifyChecked(doc, sigEl, parsedSig, union)
	if chainErr != nil && res == nil {
		return nil, chainErr
	}

	qp, sp, err := v.checkXAdESStructure(res, sigEl, policy)
	if err != nil {
		return nil, err
	}

	out := &XAdESResult{Result: res, QualifyingProperties: wrapEl(qp), SignedProperties: wrapEl(sp)}
	if ssp := xadesChildOpts(sp, "SignedSignatureProperties", allowLegacy); ssp != nil {
		if st := xadesChildOpts(ssp, "SigningTime", allowLegacy); st != nil {
			stText, err := simpleElementText(st)
			if err != nil {
				return nil, fmt.Errorf("xmldsig: SigningTime: %w", err)
			}
			t, err := parseXSDDateTime(stText)
			if err != nil {
				return nil, fmt.Errorf("xmldsig: SigningTime %q: %w", stText, err)
			}
			out.SigningTime, out.HasSigningTime = t, true
		}
		sigPol, err := parseSignaturePolicyOpts(ssp, allowLegacy)
		if err != nil {
			return nil, err
		}
		out.SignaturePolicy = sigPol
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
			if err := verifySignaturePolicyHash(p, req.Document, policy); err != nil {
				return nil, err
			}
		}
	}
	if err := validateDataObjectReferences(res, sp, allowLegacy); err != nil {
		return nil, err
	}
	material, err := v.timestampValidationMaterialOpts(sigEl, allowLegacy)
	if err != nil {
		return nil, err
	}
	if usp := xadesChildOpts(xadesChildOpts(qp, "UnsignedProperties", allowLegacy), "UnsignedSignatureProperties", allowLegacy); usp != nil {
		certRefs, revRefs, err := parseCompleteRefsOpts(usp, allowLegacy)
		if err != nil {
			return nil, err
		}
		out.CertificateRefs, out.RevocationRefs = certRefs, revRefs

		certs, err := parseCertificateValuesOpts(usp, allowLegacy)
		if err != nil {
			return nil, err
		}
		crls, ocsps, err := parseRevocationValuesOpts(usp, allowLegacy)
		if err != nil {
			return nil, err
		}
		out.EmbeddedCertificates, out.EmbeddedCRLs, out.EmbeddedOCSPs = certs, crls, ocsps
		if err := validateRefValueConsistency(out); err != nil {
			return nil, err
		}

		tsvd, err := parseTimeStampValidationDataOpts(usp, allowLegacy)
		if err != nil {
			return nil, err
		}
		out.TimeStampValidationData = tsvd
	}

	tsaTrustErr, hardTSErr := v.verifyTimeStampsOpts(doc, sp, qp, out, material, policy)
	if hardTSErr != nil {
		return nil, hardTSErr
	}
	if chainErr != nil {
		return out, chainErr
	}
	if tsaTrustErr != nil {
		return out, tsaTrustErr
	}
	return out, nil
}

// checkXAdESStructure verifies the XAdES element invariants that do not depend on certificate-chain
// trust: XAdES schema maxOccurs="1" cardinality holds, QualifyingProperties exists and @Target names
// this signature, SignedProperties exists and is covered by a SignedProperties-typed reference
// (INV-XADES-SIGNEDPROPS-COVERED), and the SigningCertificate property (or signed KeyInfo when
// AllowKeyInfoReferenceBinding is set) binds the certificate that verified
// (INV-XADES-SIGNINGCERT-BINDING).
func (v *Verifier) checkXAdESStructure(res *Result, sigEl *etree.Element, policy Policy) (*etree.Element, *etree.Element, error) {
	allowLegacy := policy.AllowLegacyXAdES
	qp, err := validateXAdESCardinality(sigEl, allowLegacy)
	if err != nil {
		return nil, nil, err
	}
	// QualifyingProperties/@Target must name the containing signature. @Target is not itself
	// signed, so confirming it matches blocks relocating a QP authored for another signature.
	if target, sigID := unprefixedAttr(qp, attrTarget), unprefixedAttr(sigEl, attrID); sigID == "" || target != "#"+sigID {
		return nil, nil, fmt.Errorf("xmldsig: QualifyingProperties/@Target %q does not match signature Id %q", target, sigID)
	}
	sp := xadesChildOpts(qp, "SignedProperties", allowLegacy)
	if sp == nil {
		return nil, nil, errors.New("xmldsig: QualifyingProperties has no SignedProperties")
	}
	if !signedPropertiesCoveredOpts(res, sp, allowLegacy) {
		return nil, nil, fmt.Errorf("xmldsig: SignedProperties not covered by a %q reference (INV-XADES-SIGNEDPROPS-COVERED)", XAdESSignedPropertiesType)
	}
	if err := checkSigningCertificateOrKeyInfoBinding(res, sp, res.SigningCert, policy); err != nil {
		return nil, nil, err
	}
	return qp, sp, nil
}

func (v *Verifier) timestampValidationMaterial(sigEl *etree.Element) (timestampValidationMaterial, error) {
	return v.timestampValidationMaterialOpts(sigEl, v.policy().AllowLegacyXAdES)
}

func (v *Verifier) timestampValidationMaterialOpts(sigEl *etree.Element, allowLegacy bool) (timestampValidationMaterial, error) {
	material := timestampValidationMaterial{
		CRLs:  append([]*x509.RevocationList(nil), v.CRLs...),
		OCSPs: append([]*ocsp.Response(nil), v.OCSPResponses...),
	}
	usp := xadesChildOpts(xadesChildOpts(findQualifyingPropertiesOpts(sigEl, allowLegacy), "UnsignedProperties", allowLegacy), "UnsignedSignatureProperties", allowLegacy)
	if usp == nil {
		return material, nil
	}
	certs, err := parseCertificateValuesOpts(usp, allowLegacy)
	if err != nil {
		return material, err
	}
	material.Intermediates = append(material.Intermediates, certs...)
	crls, ocsps, err := parseRevocationValuesOpts(usp, allowLegacy)
	if err != nil {
		return material, err
	}
	material.CRLs = append(material.CRLs, crls...)
	material.OCSPs = append(material.OCSPs, ocsps...)
	tsvd, err := parseTimeStampValidationDataOpts(usp, allowLegacy)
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

// verifyTimeStampsOpts validates every timestamp in SignedDataObjectProperties and
// UnsignedSignatureProperties. Every token's CMS signature, imprint hash allow-list, and message
// imprint (INV-TS-IMPRINT) are verified unconditionally (returning hardErr on any mismatch or
// malformed token). If only TSA chain trust is missing or untrusted (TSARoots == nil or TSA X.509
// chain build error), verification continues across remaining tokens so no later tampered imprint
// is masked, and tsaTrustErr is returned alongside nil hardErr.
func (v *Verifier) verifyTimeStampsOpts(doc *etree.Document, sp, qp *etree.Element, out *XAdESResult, material timestampValidationMaterial, policy Policy) (tsaTrustErr, hardErr error) {
	res := out.Result
	allowLegacy := policy.AllowLegacyXAdES
	recordTSATrust := func(label string, err error) error {
		wrapped := fmt.Errorf("xmldsig: %s: %w", label, err)
		if isTSATrustIndeterminate(err) {
			if tsaTrustErr == nil {
				tsaTrustErr = wrapped
			}
			return nil
		}
		return wrapped
	}

	if sdop := xadesChildOpts(sp, "SignedDataObjectProperties", allowLegacy); sdop != nil {
		for _, tsEl := range xadesChildrenOpts(sdop, "AllDataObjectsTimeStamp", allowLegacy) {
			info, err := v.verifyDataObjectTimeStampOpts(doc, res, tsEl, nil, material, policy)
			if err != nil {
				if herr := recordTSATrust("data-object timestamp", err); herr != nil {
					return nil, herr
				}
				continue
			}
			out.DataObjectTimeStamps = append(out.DataObjectTimeStamps, info)
		}
		for _, tsEl := range xadesChildrenOpts(sdop, "IndividualDataObjectsTimeStamp", allowLegacy) {
			includeIDs, err := timeStampIncludeIDsOpts(tsEl, allowLegacy)
			if err != nil {
				return nil, err
			}
			info, err := v.verifyDataObjectTimeStampOpts(doc, res, tsEl, includeIDs, material, policy)
			if err != nil {
				if herr := recordTSATrust("data-object timestamp", err); herr != nil {
					return nil, herr
				}
				continue
			}
			out.DataObjectTimeStamps = append(out.DataObjectTimeStamps, info)
		}
	}

	if usp := xadesChildOpts(xadesChildOpts(qp, "UnsignedProperties", allowLegacy), "UnsignedSignatureProperties", allowLegacy); usp != nil {
		for _, tsEl := range xadesChildrenOpts(usp, "SignatureTimeStamp", allowLegacy) {
			c14n, prefixes, err := timestampC14N(tsEl, policy)
			if err != nil {
				return nil, err
			}
			input, err := signatureTimeStampInput(doc, res.Signature, c14n, prefixes)
			if err != nil {
				return nil, err
			}
			info, err := verifyTimeStampToken(tsEl, input, policy, v.TSARoots, material)
			if err != nil {
				if herr := recordTSATrust("SignatureTimeStamp", err); herr != nil {
					return nil, herr
				}
				continue
			}
			// The signing certificate must have been valid when the signature was timestamped (Annex
			// G.2.2). A timestamp BEFORE the certificate's notBefore is a definitive backdating indicator
			// (the signature provably predates its own certificate) — surfaced specifically so the SVA
			// layer reports FAILED/NOT_YET_VALID rather than the generic SIG_CONSTRAINTS_FAILURE.
			if res.SigningCert != nil {
				if info.Time.Before(res.SigningCert.NotBefore) && v.TSARoots != nil {
					return nil, fmt.Errorf("%w: SignatureTimeStamp time %s", ErrTimestampBeforeIssuance, info.Time)
				}
				if info.Time.Before(res.SigningCert.NotBefore) || info.Time.After(res.SigningCert.NotAfter) {
					return nil, fmt.Errorf("xmldsig: signing certificate not valid at SignatureTimeStamp time %s", info.Time)
				}
			}
			out.SignatureTimeStamps = append(out.SignatureTimeStamps, info)
		}

		// XAdES-X: SigAndRefsTimeStamp / RefsOnlyTimeStamp (V1, TS 101 903 §7.5) and their V2 forms
		// (EN 319 132-1 §A.1.5).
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
			for _, tsEl := range xadesChildrenOpts(usp, x.name, allowLegacy) {
				c14n, prefixes, err := timestampC14N(tsEl, policy)
				if err != nil {
					return nil, err
				}
				var input []byte
				if x.sigAndRefs {
					input, err = sigAndRefsTimeStampInputOpts(doc, res.Signature, usp, tsEl, c14n, prefixes, x.covered, v.idAttrs(), allowLegacy)
				} else {
					input, err = refsOnlyTimeStampInputOpts(doc, usp, tsEl, c14n, prefixes, x.covered, v.idAttrs(), allowLegacy)
				}
				if err != nil {
					return nil, err
				}
				info, err := verifyTimeStampToken(tsEl, input, policy, v.TSARoots, material)
				if err != nil {
					if herr := recordTSATrust(x.name, err); herr != nil {
						return nil, herr
					}
					continue
				}
				out.XTimeStamps = append(out.XTimeStamps, info)
			}
		}

		// XAdES B-LTA: each ArchiveTimeStamp covers the whole signature up to (excluding) itself
		// (EN 319 132-1 §5.5.2.3), so a chain is validated against monotonically growing prefixes.
		// Iterate in document order so out.ArchiveTimeStamps is chain-ordered.
		for _, tok := range usp.Child {
			tsEl, ok := tok.(*etree.Element)
			if !ok || tsEl.Tag != "ArchiveTimeStamp" || !isXAdESNamespace(tsEl.NamespaceURI(), allowLegacy) {
				continue
			}
			c14n, prefixes, err := timestampC14N(tsEl, policy)
			if err != nil {
				return nil, err
			}
			input, err := archiveTimeStampInputOpts(doc, res.Signature, qp, usp, tsEl, c14n, prefixes, v.idAttrs(), allowLegacy)
			if err != nil {
				return nil, err
			}
			info, err := verifyTimeStampToken(tsEl, input, policy, v.TSARoots, material)
			if err != nil {
				if herr := recordTSATrust("ArchiveTimeStamp", err); herr != nil {
					return nil, herr
				}
				continue
			}
			out.ArchiveTimeStamps = append(out.ArchiveTimeStamps, info)
		}
	}
	return tsaTrustErr, nil
}

// verifyDataObjectTimeStamp validates one data-object timestamp over its covered references
// (includeIDs nil ⇒ all non-SignedProperties references).
func (v *Verifier) verifyDataObjectTimeStamp(doc *etree.Document, res *Result, tsEl *etree.Element, includeIDs map[string]bool, material timestampValidationMaterial) (*TimeStampInfo, error) {
	info, err := v.verifyDataObjectTimeStampOpts(doc, res, tsEl, includeIDs, material, v.policy())
	if err != nil {
		if strings.HasPrefix(err.Error(), "xmldsig: data-object timestamp reference") || strings.HasPrefix(err.Error(), "xmldsig: data-object timestamp covers") {
			return nil, err
		}
		return nil, fmt.Errorf("xmldsig: data-object timestamp: %w", err)
	}
	return info, nil
}

func (v *Verifier) verifyDataObjectTimeStampOpts(doc *etree.Document, res *Result, tsEl *etree.Element, includeIDs map[string]bool, material timestampValidationMaterial, policy Policy) (*TimeStampInfo, error) {
	input, err := dataObjectsTimeStampInputOpts(doc, res.Signature, v.idAttrs(), includeIDs, policy.AllowLegacyXAdES)
	if err != nil {
		return nil, err
	}
	return verifyTimeStampToken(tsEl, input, policy, v.TSARoots, material)
}

// timeStampIncludeIDs reads the ds:Reference Ids an IndividualDataObjectsTimeStamp's Include
// elements point to.
func timeStampIncludeIDs(tsEl *etree.Element) (map[string]bool, error) {
	return timeStampIncludeIDsOpts(tsEl, false)
}

func timeStampIncludeIDsOpts(tsEl *etree.Element, allowLegacy bool) (map[string]bool, error) {
	ids := map[string]bool{}
	for _, inc := range xadesChildrenOpts(tsEl, "Include", allowLegacy) {
		id, err := objectReferenceTarget(unprefixedAttr(inc, attrURI))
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
	return parseSignaturePolicyOpts(ssp, false)
}

func parseSignaturePolicyOpts(ssp *etree.Element, allowLegacy bool) (*ParsedSignaturePolicy, error) {
	spis := xadesChildrenOpts(ssp, "SignaturePolicyIdentifier", allowLegacy)
	if len(spis) == 0 {
		return nil, nil
	}
	if len(spis) > 1 {
		return nil, fmt.Errorf("xmldsig: %d SignaturePolicyIdentifier elements, want at most 1", len(spis))
	}
	spi := spis[0]
	impliedEls := xadesChildrenOpts(spi, "SignaturePolicyImplied", allowLegacy)
	idEls := xadesChildrenOpts(spi, "SignaturePolicyId", allowLegacy)
	if len(impliedEls) > 1 || len(idEls) > 1 || (len(impliedEls) > 0 && len(idEls) > 0) {
		return nil, errors.New("xmldsig: SignaturePolicyIdentifier must contain either SignaturePolicyId or SignaturePolicyImplied, not both")
	}
	if len(impliedEls) == 1 {
		return &ParsedSignaturePolicy{Implied: true}, nil
	}
	if len(idEls) == 0 {
		return nil, errors.New("xmldsig: SignaturePolicyIdentifier has neither SignaturePolicyId nor SignaturePolicyImplied")
	}
	id := idEls[0]
	p := &ParsedSignaturePolicy{}
	if sigPolID := xadesChildOpts(id, "SigPolicyId", allowLegacy); sigPolID != nil {
		if ident := xadesChildOpts(sigPolID, "Identifier", allowLegacy); ident != nil {
			identText, err := simpleElementText(ident)
			if err != nil {
				return nil, fmt.Errorf("xmldsig: SigPolicyId Identifier: %w", err)
			}
			p.Identifier = strings.TrimSpace(identText)
		}
	}
	if tsEl := childElem(id, NamespaceDS, elemTransforms); tsEl != nil {
		p.Transforms = parseTransformsElement(tsEl)
	}
	if hash := xadesChildOpts(id, "SigPolicyHash", allowLegacy); hash != nil {
		if dm := childElem(hash, NamespaceDS, elemDigestMethod); dm != nil {
			p.DigestMethod = AlgorithmID(unprefixedAttr(dm, attrAlgorithm))
		}
		if dv := childElem(hash, NamespaceDS, elemDigestValue); dv != nil {
			val, err := decodeBase64Element(dv)
			if err != nil {
				return nil, fmt.Errorf("xmldsig: SigPolicyHash value: %w", err)
			}
			p.DigestValue = val
		}
	}
	if quals := xadesChildOpts(id, "SigPolicyQualifiers", allowLegacy); quals != nil {
		if q := xadesChildOpts(quals, "SigPolicyQualifier", allowLegacy); q != nil {
			if spuri := xadesChildOpts(q, "SPURI", allowLegacy); spuri != nil {
				spuriText, err := simpleElementText(spuri)
				if err != nil {
					return nil, fmt.Errorf("xmldsig: SPURI: %w", err)
				}
				p.SPURI = strings.TrimSpace(spuriText)
			}
		}
	}
	return p, nil
}

// validateDataObjectReferences confirms every DataObjectFormat/@ObjectReference and
// CommitmentTypeIndication/ObjectReference resolves to a ds:Reference Id in SignedInfo or in a
// digest-validated signed ds:Manifest of this signature.
func validateDataObjectReferences(res *Result, sp *etree.Element, allowLegacy bool) error {
	sdop := xadesChildOpts(sp, "SignedDataObjectProperties", allowLegacy)
	if sdop == nil {
		return nil
	}
	refIDs := map[string]bool{}
	for _, r := range res.Signature.SignedInfo.References {
		if r.Id != "" {
			refIDs[r.Id] = true
		}
	}
	for _, vr := range res.References {
		if vr.Reference.Type != ManifestReferenceType || len(vr.DigestInput) == 0 || !hasOnlyCanonicalizationTransforms(vr.Reference) {
			continue
		}
		maniEl := etreeEl(vr.Element)
		if !nsLocal(maniEl, NamespaceDS, elemManifest) {
			continue
		}
		for _, mr := range childElems(maniEl, NamespaceDS, elemReference) {
			if id := unprefixedAttr(mr, attrID); id != "" {
				refIDs[id] = true
			}
		}
	}
	return checkDataObjectPropertiesRefs(sdop, refIDs, allowLegacy)
}

func checkDataObjectPropertiesRefs(sdop *etree.Element, refIDs map[string]bool, allowLegacy bool) error {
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
	for _, dof := range xadesChildrenOpts(sdop, "DataObjectFormat", allowLegacy) {
		if err := check(unprefixedAttr(dof, "ObjectReference")); err != nil {
			return err
		}
	}
	for _, cti := range xadesChildrenOpts(sdop, "CommitmentTypeIndication", allowLegacy) {
		for _, or := range xadesChildrenOpts(cti, "ObjectReference", allowLegacy) {
			orText, err := simpleElementText(or)
			if err != nil {
				return fmt.Errorf("xmldsig: ObjectReference: %w", err)
			}
			if err := check(strings.TrimSpace(orText)); err != nil {
				return err
			}
		}
	}
	return nil
}

// signedPropertiesCovered reports whether one of the validated references carries an accepted
// SignedProperties Type, resolves to the exact SignedProperties element, uses canonicalization-only
// transforms, and digested a non-empty SignedProperties octet sequence.
func signedPropertiesCovered(res *Result, sp *etree.Element) bool {
	return signedPropertiesCoveredOpts(res, sp, false)
}

func signedPropertiesCoveredOpts(res *Result, sp *etree.Element, allowLegacy bool) bool {
	for _, vr := range res.References {
		if isSignedPropertiesType(vr.Reference.Type, allowLegacy) && etreeEl(vr.Element) == sp &&
			len(vr.DigestInput) > 0 && hasOnlyCanonicalizationTransforms(vr.Reference) {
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

func checkSigningCertificateOrKeyInfoBinding(res *Result, sp *etree.Element, cert *x509.Certificate, policy Policy) error {
	allowLegacy := policy.AllowLegacyXAdES
	ssp := xadesChildOpts(sp, "SignedSignatureProperties", allowLegacy)
	if ssp != nil && xadesChildOpts(ssp, "SigningCertificateV2", allowLegacy) == nil &&
		xadesChildOpts(ssp, "SigningCertificate", allowLegacy) == nil && policy.AllowKeyInfoReferenceBinding {
		if cert == nil {
			return errors.New("xmldsig: XAdES verification requires an established signing certificate (use certificate-chain trust)")
		}
		if keyInfoReferenceCoversCert(res, cert) {
			return nil
		}
		return errors.New("xmldsig: BES SignedProperties has no SigningCertificate(V2) and ds:KeyInfo is not signed by a Reference (INV-XADES-SIGNINGCERT-BINDING)")
	}
	return checkSigningCertificateBinding(sp, cert, policy)
}

// keyInfoReferenceCoversCert verifies the legacy TS 101 903 §4.4.1 / EN 319 102-1 §5.2.3.4
// alternative binding: ds:KeyInfo contains cert AND at least one validated ds:Reference resolves to
// ds:KeyInfo (or a subtree inside it containing cert's ds:X509Certificate) without any signature-
// excluding transform that would strip ds:Signature/ds:KeyInfo from the digested octets.
func keyInfoReferenceCoversCert(res *Result, cert *x509.Certificate) bool {
	if res == nil || res.Signature == nil || res.Signature.KeyInfo == nil || res.Signature.KeyInfo.el == nil || cert == nil {
		return false
	}
	kiEl := res.Signature.KeyInfo.el
	for _, vr := range res.References {
		el := vr.targetElement()
		if el == nil || !elementContains(kiEl, el) {
			continue
		}
		if !subtreeContainsX509Certificate(el, cert.Raw) {
			continue
		}
		usesBase64 := false
		excludesSig := false
		for _, t := range vr.Reference.Transforms {
			switch t.Algorithm {
			case AlgEnvelopedSignature, AlgXPath, AlgXPathFilter2:
				excludesSig = true
			case AlgBase64:
				usesBase64 = true
			}
		}
		if excludesSig {
			continue
		}
		if usesBase64 {
			if bytes.Equal(vr.DigestInput, cert.Raw) {
				return true
			}
			continue
		}
		if len(vr.DigestInput) > 0 {
			return true
		}
	}
	return false
}

func subtreeContainsX509Certificate(root *etree.Element, wantDER []byte) bool {
	stack := []*etree.Element{root}
	for len(stack) > 0 {
		el := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if nsLocal(el, NamespaceDS, "X509Certificate") {
			if der, err := decodeBase64Element(el); err == nil && bytes.Equal(der, wantDER) {
				return true
			}
		}
		for _, tok := range el.Child {
			if c, ok := tok.(*etree.Element); ok {
				stack = append(stack, c)
			}
		}
	}
	return false
}

// checkSigningCertificateBinding enforces INV-XADES-SIGNINGCERT-BINDING:
//   - At most one SigningCertificateV2 and at most one SigningCertificate may appear under
//     SignedSignatureProperties; when both appear, both must bind cert.
//   - For SigningCertificateV2 (EN 319 132-1 §5.2.2): the FIRST Cert (Cert[0]) strictly must digest
//     the signing certificate under a policy-allowed digest algorithm, and if optional
//     IssuerSerialV2 is present, its DER ESS IssuerSerial must match cert's issuer and serial.
//   - For legacy V1 SigningCertificate (TS 101 903 §7.2.2; EN 319 102-1 §5.2.3.4 step 2): every
//     Cert entry must carry a well-formed CertDigest and IssuerSerial (non-empty ds:X509IssuerName +
//     valid decimal ds:X509SerialNumber), and at least one Cert entry must match the signing
//     certificate's digest and serial number under a policy-allowed digest algorithm.
func checkSigningCertificateBinding(sp *etree.Element, cert *x509.Certificate, policy Policy) error {
	if cert == nil {
		return errors.New("xmldsig: XAdES verification requires an established signing certificate (use certificate-chain trust)")
	}
	allowLegacy := policy.AllowLegacyXAdES
	ssps := xadesChildrenOpts(sp, "SignedSignatureProperties", allowLegacy)
	if len(ssps) == 0 {
		return errors.New("xmldsig: SignedProperties has no SignedSignatureProperties")
	}
	if len(ssps) > 1 {
		return fmt.Errorf("xmldsig: %d SignedSignatureProperties elements, want at most 1", len(ssps))
	}
	ssp := ssps[0]
	scV2s := xadesChildrenOpts(ssp, "SigningCertificateV2", allowLegacy)
	scV1s := xadesChildrenOpts(ssp, "SigningCertificate", allowLegacy)
	if len(scV2s) > 1 {
		return fmt.Errorf("xmldsig: %d SigningCertificateV2 elements, want at most 1", len(scV2s))
	}
	if len(scV1s) > 1 {
		return fmt.Errorf("xmldsig: %d SigningCertificate elements, want at most 1", len(scV1s))
	}
	if len(scV2s) == 0 && len(scV1s) == 0 {
		return errors.New("xmldsig: BES SignedProperties has no SigningCertificate(V2) (INV-XADES-SIGNINGCERT-BINDING)")
	}
	if len(scV2s) == 1 {
		certEls := xadesChildrenOpts(scV2s[0], "Cert", allowLegacy)
		if len(certEls) == 0 {
			return errors.New("xmldsig: SigningCertificate has no Cert")
		}
		if err := verifyXAdESCertEl(certEls[0], cert, policy, true); err != nil {
			return err
		}
		// Validate remaining Cert entries' structural well-formedness (if any).
		for _, extra := range certEls[1:] {
			if err := validateXAdESCertElStructure(extra, allowLegacy, true); err != nil {
				return err
			}
		}
	}
	if len(scV1s) == 1 {
		certEls := xadesChildrenOpts(scV1s[0], "Cert", allowLegacy)
		if len(certEls) == 0 {
			return errors.New("xmldsig: SigningCertificate has no Cert")
		}
		var disallowedErr error
		matched := false
		for _, certEl := range certEls {
			err := verifyXAdESCertEl(certEl, cert, policy, false)
			if err == nil {
				matched = true
			} else if errors.Is(err, ErrAlgorithmNotAllowed) {
				if disallowedErr == nil {
					disallowedErr = err
				}
			} else if !errors.Is(err, errCertDigestMismatch) {
				return err
			}
		}
		if !matched {
			if disallowedErr != nil {
				return disallowedErr
			}
			return errors.New("xmldsig: SigningCertificate digest does not match the signing certificate (INV-XADES-SIGNINGCERT-BINDING)")
		}
	}
	return nil
}

var errCertDigestMismatch = errors.New("xmldsig: SigningCertificate digest does not match the signing certificate (INV-XADES-SIGNINGCERT-BINDING)")

func parseXSDDecimalInteger(raw string) (*big.Int, error) {
	s := strings.TrimSpace(raw)
	if len(s) == 0 {
		return nil, errors.New("empty integer")
	}
	start := 0
	if s[0] == '+' || s[0] == '-' {
		start = 1
	}
	if start >= len(s) {
		return nil, fmt.Errorf("invalid integer %q", raw)
	}
	for i := start; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return nil, fmt.Errorf("non-decimal character in integer %q", raw)
		}
	}
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		return nil, fmt.Errorf("invalid integer %q", raw)
	}
	return n, nil
}

// parseIssuerSerialV2DER parses a DER-encoded ESS/X.509 IssuerSerial structure
// (SEQUENCE { issuer GeneralNames, serialNumber CertificateSerialNumber, issuerUID BIT STRING OPTIONAL })
// and returns the DER-encoded X.500 Name payloads of all directoryName [4] EXPLICIT GeneralName entries
// alongside serialNumber.
func parseIssuerSerialV2DER(der []byte) ([][]byte, *big.Int, error) {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(der, &seq)
	if err != nil || len(rest) != 0 || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return nil, nil, errors.New("xmldsig: malformed IssuerSerialV2 ASN.1 SEQUENCE")
	}
	var gns asn1.RawValue
	body, err := asn1.Unmarshal(seq.Bytes, &gns)
	if err != nil || gns.Class != asn1.ClassUniversal || gns.Tag != asn1.TagSequence || !gns.IsCompound || len(gns.Bytes) == 0 {
		return nil, nil, errors.New("xmldsig: malformed IssuerSerialV2 GeneralNames")
	}
	var dirNames [][]byte
	gnRest := gns.Bytes
	for len(gnRest) > 0 {
		var gn asn1.RawValue
		gnRest, err = asn1.Unmarshal(gnRest, &gn)
		if err != nil {
			return nil, nil, errors.New("xmldsig: malformed GeneralName in IssuerSerialV2")
		}
		if gn.Class == asn1.ClassContextSpecific && gn.Tag == 4 && gn.IsCompound {
			var rdn pkix.RDNSequence
			rRest, err := asn1.Unmarshal(gn.Bytes, &rdn)
			if err != nil || len(rRest) != 0 {
				return nil, nil, errors.New("xmldsig: malformed directoryName in IssuerSerialV2")
			}
			dirNames = append(dirNames, gn.Bytes)
		}
	}
	if len(dirNames) == 0 {
		return nil, nil, errors.New("xmldsig: IssuerSerialV2 GeneralNames has no directoryName")
	}
	var serial *big.Int
	body, err = asn1.Unmarshal(body, &serial)
	if err != nil || serial == nil {
		return nil, nil, errors.New("xmldsig: malformed serialNumber in IssuerSerialV2")
	}
	if len(body) > 0 {
		var issuerUID asn1.BitString
		body, err = asn1.Unmarshal(body, &issuerUID)
		if err != nil || len(body) != 0 {
			return nil, nil, errors.New("xmldsig: unexpected trailing fields in IssuerSerialV2")
		}
	}
	return dirNames, serial, nil
}

func rdnSequenceEqual(aDER, bDER []byte) bool {
	if bytes.Equal(aDER, bDER) {
		return true
	}
	var a, b pkix.RDNSequence
	if rest, err := asn1.Unmarshal(aDER, &a); err != nil || len(rest) != 0 {
		return false
	}
	if rest, err := asn1.Unmarshal(bDER, &b); err != nil || len(rest) != 0 {
		return false
	}
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if len(a[i]) != len(b[i]) {
			return false
		}
		for j := range a[i] {
			if !a[i][j].Type.Equal(b[i][j].Type) {
				return false
			}
			as, aOK := a[i][j].Value.(string)
			bs, bOK := b[i][j].Value.(string)
			if aOK && bOK {
				if as != bs {
					return false
				}
			} else if fmt.Sprint(a[i][j].Value) != fmt.Sprint(b[i][j].Value) {
				return false
			}
		}
	}
	return true
}

func issuerSerialV2MatchesCert(der []byte, cert *x509.Certificate) error {
	dirNames, serial, err := parseIssuerSerialV2DER(der)
	if err != nil {
		return err
	}
	if serial.Cmp(cert.SerialNumber) != 0 {
		return errors.New("xmldsig: IssuerSerialV2 serialNumber does not match signing certificate (INV-XADES-SIGNINGCERT-BINDING)")
	}
	for _, dn := range dirNames {
		if rdnSequenceEqual(dn, cert.RawIssuer) {
			return nil
		}
	}
	return errors.New("xmldsig: IssuerSerialV2 issuer directoryName does not match signing certificate (INV-XADES-SIGNINGCERT-BINDING)")
}

func parseV1IssuerSerial(certEl *etree.Element, allowLegacy bool) (*big.Int, error) {
	if len(xadesChildrenOpts(certEl, "IssuerSerialV2", allowLegacy)) > 0 {
		return nil, errors.New("xmldsig: V1 SigningCertificate Cert must not contain IssuerSerialV2")
	}
	isEls := xadesChildrenOpts(certEl, "IssuerSerial", allowLegacy)
	if len(isEls) != 1 {
		return nil, errors.New("xmldsig: V1 SigningCertificate Cert requires a single IssuerSerial")
	}
	issuers := childElems(isEls[0], NamespaceDS, "X509IssuerName")
	serials := childElems(isEls[0], NamespaceDS, "X509SerialNumber")
	if len(issuers) != 1 || len(serials) != 1 {
		return nil, errors.New("xmldsig: IssuerSerial requires X509IssuerName and X509SerialNumber")
	}
	issText, err := simpleElementText(issuers[0])
	if err != nil {
		return nil, fmt.Errorf("xmldsig: IssuerSerial X509IssuerName: %w", err)
	}
	if strings.TrimSpace(issText) == "" {
		return nil, errors.New("xmldsig: IssuerSerial X509IssuerName is empty")
	}
	serText, err := simpleElementText(serials[0])
	if err != nil {
		return nil, fmt.Errorf("xmldsig: IssuerSerial X509SerialNumber: %w", err)
	}
	serial, err := parseXSDDecimalInteger(serText)
	if err != nil {
		return nil, fmt.Errorf("xmldsig: IssuerSerial X509SerialNumber: %w", err)
	}
	return serial, nil
}

func parseV2OptionalIssuerSerial(certEl *etree.Element, allowLegacy bool) ([]byte, bool, error) {
	if len(xadesChildrenOpts(certEl, "IssuerSerial", allowLegacy)) > 0 {
		return nil, false, errors.New("xmldsig: SigningCertificateV2 Cert must not contain V1 IssuerSerial")
	}
	v2Els := xadesChildrenOpts(certEl, "IssuerSerialV2", allowLegacy)
	if len(v2Els) == 0 {
		return nil, false, nil
	}
	if len(v2Els) > 1 {
		return nil, false, errors.New("xmldsig: Cert has multiple IssuerSerialV2 elements")
	}
	der, err := decodeBase64Element(v2Els[0])
	if err != nil {
		return nil, false, fmt.Errorf("xmldsig: IssuerSerialV2 base64: %w", err)
	}
	if _, _, err := parseIssuerSerialV2DER(der); err != nil {
		return nil, false, err
	}
	return der, true, nil
}

func validateXAdESCertElStructure(certEl *etree.Element, allowLegacy bool, isV2 bool) error {
	cds := xadesChildrenOpts(certEl, "CertDigest", allowLegacy)
	if len(cds) != 1 {
		return errors.New("xmldsig: Cert requires a single CertDigest")
	}
	dms := childElems(cds[0], NamespaceDS, elemDigestMethod)
	dvs := childElems(cds[0], NamespaceDS, elemDigestValue)
	if len(dms) != 1 || len(dvs) != 1 {
		return errors.New("xmldsig: CertDigest missing DigestMethod or DigestValue")
	}
	if _, err := decodeBase64Element(dvs[0]); err != nil {
		return fmt.Errorf("xmldsig: CertDigest value: %w", err)
	}
	if isV2 {
		_, _, err := parseV2OptionalIssuerSerial(certEl, allowLegacy)
		return err
	}
	_, err := parseV1IssuerSerial(certEl, allowLegacy)
	return err
}

// verifyXAdESCertEl is the canonical XAdES Cert verifier shared by selectSigningCertificate and
// checkSigningCertificateBinding: it enforces policy.Digest on CertDigest/DigestMethod, checks
// IssuerSerial (V1) or optional IssuerSerialV2 (V2) structure and certificate identity, and
// compares CertDigest against cert.Raw in constant time.
func verifyXAdESCertEl(certEl *etree.Element, cert *x509.Certificate, policy Policy, isV2 bool) error {
	allowLegacy := policy.AllowLegacyXAdES
	cds := xadesChildrenOpts(certEl, "CertDigest", allowLegacy)
	if len(cds) == 0 {
		return errors.New("xmldsig: Cert has no CertDigest")
	}
	if len(cds) > 1 {
		return errors.New("xmldsig: Cert has multiple CertDigest elements")
	}
	dms := childElems(cds[0], NamespaceDS, elemDigestMethod)
	dvs := childElems(cds[0], NamespaceDS, elemDigestValue)
	if len(dms) != 1 || len(dvs) != 1 {
		return errors.New("xmldsig: CertDigest missing DigestMethod or DigestValue")
	}
	want, err := decodeBase64Element(dvs[0])
	if err != nil {
		return fmt.Errorf("xmldsig: CertDigest value: %w", err)
	}
	certDigestMethod := AlgorithmID(unprefixedAttr(dms[0], attrAlgorithm))
	if !policy.Digest[certDigestMethod] {
		return fmt.Errorf("%w: SigningCertificate CertDigest %q", ErrAlgorithmNotAllowed, certDigestMethod)
	}
	got, err := digest(certDigestMethod, cert.Raw)
	if err != nil {
		return err
	}

	var v1Serial *big.Int
	var v2DER []byte
	var hasV2 bool
	if isV2 {
		v2DER, hasV2, err = parseV2OptionalIssuerSerial(certEl, allowLegacy)
		if err != nil {
			return err
		}
	} else {
		v1Serial, err = parseV1IssuerSerial(certEl, allowLegacy)
		if err != nil {
			return err
		}
	}

	if subtle.ConstantTimeCompare(got, want) != 1 {
		return errCertDigestMismatch
	}
	if isV2 {
		if hasV2 {
			if err := issuerSerialV2MatchesCert(v2DER, cert); err != nil {
				return err
			}
		}
	} else if v1Serial.Cmp(cert.SerialNumber) != 0 {
		return errors.New("xmldsig: SigningCertificate IssuerSerial X509SerialNumber does not match signing certificate (INV-XADES-SIGNINGCERT-BINDING)")
	}
	return nil
}
