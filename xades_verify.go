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
	}
	return out, nil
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
