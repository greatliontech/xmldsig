package xmldsig

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"time"

	"github.com/beevik/etree"
	"golang.org/x/crypto/ocsp"
)

// CompleteRefs configures XAdES-C (ExtendC): references to the CA certificates and the
// revocation data (CRLs / OCSP responses) that validate the signing certificate's chain. These
// are unsigned properties; they store digests and identifiers (the values themselves land in
// X-L). The caller supplies the chain and revocation material (fetching lands with X-L).
type CompleteRefs struct {
	Certificates   []*x509.Certificate // CA chain certificates (excluding the signing certificate)
	CRLs           [][]byte            // DER-encoded CRLs
	OCSPResponses  [][]byte            // DER-encoded OCSP responses
	Digest         AlgorithmID         // digest for the references; default SHA-256
	IssuerSerialV1 bool                // use the V1 IssuerSerial form in certificate references
}

func (c *CompleteRefs) digest() AlgorithmID {
	if c.Digest == "" {
		return AlgSHA256
	}
	return c.Digest
}

// CertificateRef is a parsed CompleteCertificateRefs/Cert reference (its CertDigest).
type CertificateRef struct {
	el           *etree.Element
	DigestMethod AlgorithmID
	DigestValue  []byte
}

// RevocationRef is a parsed CompleteRevocationRefs reference (a CRLRef or OCSPRef DigestAlgAndValue).
type RevocationRef struct {
	el           *etree.Element
	Kind         string // "CRL" or "OCSP"
	DigestMethod AlgorithmID
	DigestValue  []byte
}

// parseDigestElement reads a xades CertDigest / DigestAlgAndValue (ds:DigestMethod +
// ds:DigestValue). It is nil-safe so callers can pass the result of an optional lookup.
func parseDigestElement(el *etree.Element) (AlgorithmID, []byte, error) {
	if el == nil {
		return "", nil, fmt.Errorf("xmldsig: missing digest element")
	}
	dm := childElem(el, NamespaceDS, elemDigestMethod)
	dv := childElem(el, NamespaceDS, elemDigestValue)
	if dm == nil || dv == nil {
		return "", nil, fmt.Errorf("xmldsig: digest element missing DigestMethod or DigestValue")
	}
	val, err := decodeBase64Element(dv)
	if err != nil {
		return "", nil, err
	}
	return AlgorithmID(unprefixedAttr(dm, attrAlgorithm)), val, nil
}

// parseCompleteRefs parses the CompleteCertificateRefs and CompleteRevocationRefs of an
// UnsignedSignatureProperties (XAdES-C). CertDigest (Cert) and DigestAlgAndValue (CRLRef) are
// required; DigestAlgAndValue is optional on OCSPRef (schema `?`), so an OCSPRef without one is
// kept with a nil digest rather than rejected.
func parseCompleteRefs(usp *etree.Element) ([]*CertificateRef, []*RevocationRef, error) {
	return parseCompleteRefsOpts(usp, false)
}

func parseCompleteRefsOpts(usp *etree.Element, allowLegacy bool) ([]*CertificateRef, []*RevocationRef, error) {
	var certRefs []*CertificateRef
	var revRefs []*RevocationRef

	// Both the V1 CompleteCertificateRefs (TS 101 903) and the V2 CompleteCertificateRefsV2
	// (EN 319 132-1 §A.1.1) carry the same xades:CertRefs/Cert/CertDigest structure.
	for _, ccrName := range []string{"CompleteCertificateRefs", "CompleteCertificateRefsV2"} {
		ccrs := xadesChildrenOpts(usp, ccrName, allowLegacy)
		if len(ccrs) > 1 {
			return nil, nil, fmt.Errorf("xmldsig: %d %s elements, want at most 1", len(ccrs), ccrName)
		}
		if len(ccrs) == 0 {
			continue
		}
		certRefEls := xadesChildrenOpts(ccrs[0], "CertRefs", allowLegacy)
		if len(certRefEls) > 1 {
			return nil, nil, fmt.Errorf("xmldsig: %d CertRefs elements in %s, want at most 1", len(certRefEls), ccrName)
		}
		for _, certEl := range certRefEls {
			for _, c := range xadesChildrenOpts(certEl, "Cert", allowLegacy) {
				dm, dv, err := parseDigestElement(xadesChildOpts(c, "CertDigest", allowLegacy))
				if err != nil {
					return nil, nil, fmt.Errorf("xmldsig: %s Cert: %w", ccrName, err)
				}
				certRefs = append(certRefs, &CertificateRef{el: c, DigestMethod: dm, DigestValue: dv})
			}
		}
	}

	crrs := xadesChildrenOpts(usp, "CompleteRevocationRefs", allowLegacy)
	if len(crrs) > 1 {
		return nil, nil, fmt.Errorf("xmldsig: %d CompleteRevocationRefs elements, want at most 1", len(crrs))
	}
	var crr *etree.Element
	if len(crrs) == 1 {
		crr = crrs[0]
		if others := xadesChildrenOpts(crr, "OtherRefs", allowLegacy); len(others) > 1 {
			return nil, nil, fmt.Errorf("xmldsig: %d OtherRefs elements, want at most 1", len(others))
		}
	}
	for _, kind := range []struct {
		refs, ref, k string
		digestReq    bool
	}{
		{"CRLRefs", "CRLRef", "CRL", true},
		{"OCSPRefs", "OCSPRef", "OCSP", false}, // DigestAlgAndValue is optional on OCSPRef
	} {
		containers := xadesChildrenOpts(crr, kind.refs, allowLegacy)
		if len(containers) > 1 {
			return nil, nil, fmt.Errorf("xmldsig: %d %s elements, want at most 1", len(containers), kind.refs)
		}
		for _, container := range containers {
			for _, r := range xadesChildrenOpts(container, kind.ref, allowLegacy) {
				ref := &RevocationRef{el: r, Kind: kind.k}
				if dav := xadesChildOpts(r, "DigestAlgAndValue", allowLegacy); dav != nil {
					dm, dv, err := parseDigestElement(dav)
					if err != nil {
						return nil, nil, fmt.Errorf("xmldsig: %sRef: %w", kind.k, err)
					}
					ref.DigestMethod, ref.DigestValue = dm, dv
				} else if kind.digestReq {
					return nil, nil, fmt.Errorf("xmldsig: %sRef missing required DigestAlgAndValue", kind.k)
				}
				revRefs = append(revRefs, ref)
			}
		}
	}
	return certRefs, revRefs, nil
}

// extendC adds the XAdES-C unsigned properties: CompleteCertificateRefs and
// CompleteRevocationRefs.
func extendC(qp *etree.Element, opts extendConfig) error {
	cr := opts.CompleteRefs
	if cr == nil {
		return fmt.Errorf("xmldsig: ExtendC requires non-nil refs")
	}
	if len(cr.Certificates) == 0 && len(cr.CRLs) == 0 && len(cr.OCSPResponses) == 0 {
		return fmt.Errorf("xmldsig: ExtendC needs certificate and/or revocation references")
	}
	usp := ensureUnsignedSignatureProperties(qp)
	if len(cr.Certificates) > 0 {
		ccr, err := buildCompleteCertificateRefs(cr.Certificates, cr.digest(), cr.IssuerSerialV1, opts.UseV2)
		if err != nil {
			return err
		}
		usp.AddChild(ccr)
	}
	if len(cr.CRLs) > 0 || len(cr.OCSPResponses) > 0 {
		crr, err := buildCompleteRevocationRefs(cr.CRLs, cr.OCSPResponses, cr.digest())
		if err != nil {
			return err
		}
		usp.AddChild(crr)
	}
	return nil
}

// buildCompleteCertificateRefs builds the certificate-references property over the CA chain: the V1
// xades:CompleteCertificateRefs, or — when useV2 — the EN 319 132-1 §A.1.1 xadesv141:
// CompleteCertificateRefsV2 (which mandates the IssuerSerialV2 reference form, so v1 is forced off).
func buildCompleteCertificateRefs(certs []*x509.Certificate, digestMethod AlgorithmID, v1, useV2 bool) (*etree.Element, error) {
	var ccr *etree.Element
	if useV2 {
		ccr = etree.NewElement("xadesv141:CompleteCertificateRefsV2")
		ccr.CreateAttr("xmlns:xadesv141", NamespaceXAdES141)
		v1 = false
	} else {
		ccr = etree.NewElement("xades:CompleteCertificateRefs")
	}
	certRefs := ccr.CreateElement("xades:CertRefs")
	for _, c := range certs {
		certEl, err := buildCert(c, digestMethod, v1)
		if err != nil {
			return nil, err
		}
		certRefs.AddChild(certEl)
	}
	return ccr, nil
}

// buildCompleteRevocationRefs builds xades:CompleteRevocationRefs (CRLRefs and/or OCSPRefs).
func buildCompleteRevocationRefs(crls, ocsps [][]byte, digestMethod AlgorithmID) (*etree.Element, error) {
	crr := etree.NewElement("xades:CompleteRevocationRefs")
	if len(crls) > 0 {
		crlRefs := crr.CreateElement("xades:CRLRefs")
		for _, crlDER := range crls {
			ref, err := buildCRLRef(crlDER, digestMethod)
			if err != nil {
				return nil, err
			}
			crlRefs.AddChild(ref)
		}
	}
	if len(ocsps) > 0 {
		ocspRefs := crr.CreateElement("xades:OCSPRefs")
		for _, ocspDER := range ocsps {
			ref, err := buildOCSPRef(ocspDER, digestMethod)
			if err != nil {
				return nil, err
			}
			ocspRefs.AddChild(ref)
		}
	}
	return crr, nil
}

// buildCRLRef builds a xades:CRLRef: DigestAlgAndValue (over the CRL DER) then CRLIdentifier
// (Issuer, IssueTime, Number).
func buildCRLRef(crlDER []byte, digestMethod AlgorithmID) (*etree.Element, error) {
	crl, err := x509.ParseRevocationList(crlDER)
	if err != nil {
		return nil, fmt.Errorf("xmldsig: CRL: %w", err)
	}
	sum, err := digest(digestMethod, crlDER)
	if err != nil {
		return nil, err
	}
	ref := etree.NewElement("xades:CRLRef")
	ref.AddChild(buildDigestElement("DigestAlgAndValue", digestMethod, sum))
	id := ref.CreateElement("xades:CRLIdentifier")
	id.CreateElement("xades:Issuer").SetText(crl.Issuer.String())
	id.CreateElement("xades:IssueTime").SetText(crl.ThisUpdate.UTC().Format(time.RFC3339))
	if crl.Number != nil {
		id.CreateElement("xades:Number").SetText(crl.Number.String())
	}
	return ref, nil
}

// buildOCSPRef builds a xades:OCSPRef: OCSPIdentifier (ResponderID, ProducedAt) then
// DigestAlgAndValue (over the OCSP response DER).
func buildOCSPRef(ocspDER []byte, digestMethod AlgorithmID) (*etree.Element, error) {
	resp, err := ocsp.ParseResponse(ocspDER, nil)
	if err != nil {
		return nil, fmt.Errorf("xmldsig: OCSP response: %w", err)
	}
	sum, err := digest(digestMethod, ocspDER)
	if err != nil {
		return nil, err
	}
	ref := etree.NewElement("xades:OCSPRef")
	id := ref.CreateElement("xades:OCSPIdentifier")
	rid := id.CreateElement("xades:ResponderID")
	if len(resp.RawResponderName) > 0 {
		var name pkix.RDNSequence
		if _, err := asn1.Unmarshal(resp.RawResponderName, &name); err != nil {
			return nil, fmt.Errorf("xmldsig: OCSP ResponderID: %w", err)
		}
		rid.CreateElement("xades:ByName").SetText(name.String())
	} else {
		rid.CreateElement("xades:ByKey").SetText(base64.StdEncoding.EncodeToString(resp.ResponderKeyHash))
	}
	id.CreateElement("xades:ProducedAt").SetText(resp.ProducedAt.UTC().Format(time.RFC3339))
	ref.AddChild(buildDigestElement("DigestAlgAndValue", digestMethod, sum))
	return ref, nil
}
