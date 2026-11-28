package xmldsig

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/beevik/etree"
	"golang.org/x/crypto/ocsp"
)

// ValidationData configures XAdES B-LT (ExtendLT): the certificate and revocation VALUES
// embedded into the signature for long-term validation (EN 319 132-1 §5.4.2 CertificateValues,
// §5.4.3 RevocationValues). Unlike the XAdES-C/X references (which store digests), B-LT embeds the
// actual DER material so the signature is self-contained. B-LT does not require a prior C/X step.
type ValidationData struct {
	Certificates  []*x509.Certificate // trust-anchor + CA-path + revocation-signer certs (EncapsulatedX509Certificate)
	CRLs          [][]byte            // DER-encoded X.509 CRLs (EncapsulatedCRLValue)
	OCSPResponses [][]byte            // DER-encoded RFC 6960 OCSP responses (EncapsulatedOCSPValue)
}

func (vd *ValidationData) empty() bool {
	return len(vd.Certificates) == 0 && len(vd.CRLs) == 0 && len(vd.OCSPResponses) == 0
}

// extendLT adds the XAdES B-LT unsigned properties: CertificateValues and/or RevocationValues.
func extendLT(qp *etree.Element, opts extendConfig) error {
	vd := opts.ValidationData
	if vd == nil {
		return fmt.Errorf("xmldsig: ExtendLT requires non-nil validation data")
	}
	if vd.empty() {
		return fmt.Errorf("xmldsig: ExtendLT needs certificate and/or revocation values")
	}
	usp := ensureUnsignedSignatureProperties(qp)
	if len(vd.Certificates) > 0 {
		usp.AddChild(buildCertificateValues(vd.Certificates))
	}
	if len(vd.CRLs) > 0 || len(vd.OCSPResponses) > 0 {
		rv, err := buildRevocationValues(vd.CRLs, vd.OCSPResponses)
		if err != nil {
			return err
		}
		usp.AddChild(rv)
	}
	return nil
}

// buildCertificateValues builds xades:CertificateValues — one EncapsulatedX509Certificate per
// certificate (base64 of its DER). The Encoding attribute is omitted: these elements are
// definitionally DER (§5.4.2), so the default needs no qualification.
func buildCertificateValues(certs []*x509.Certificate) *etree.Element {
	cv := etree.NewElement("xades:CertificateValues")
	for _, c := range certs {
		cv.CreateElement("xades:EncapsulatedX509Certificate").SetText(base64.StdEncoding.EncodeToString(c.Raw))
	}
	return cv
}

// buildRevocationValues builds xades:RevocationValues (CRLValues and/or OCSPValues). Each input is
// parsed first so malformed DER is rejected at build time rather than embedded
// (INV-XADES-VALUE-WELLFORMED).
func buildRevocationValues(crls, ocsps [][]byte) (*etree.Element, error) {
	rv := etree.NewElement("xades:RevocationValues")
	if len(crls) > 0 {
		cv := rv.CreateElement("xades:CRLValues")
		for _, der := range crls {
			if _, err := x509.ParseRevocationList(der); err != nil {
				return nil, fmt.Errorf("xmldsig: CRL value: %w", err)
			}
			cv.CreateElement("xades:EncapsulatedCRLValue").SetText(base64.StdEncoding.EncodeToString(der))
		}
	}
	if len(ocsps) > 0 {
		ov := rv.CreateElement("xades:OCSPValues")
		for _, der := range ocsps {
			if _, err := ocsp.ParseResponse(der, nil); err != nil {
				return nil, fmt.Errorf("xmldsig: OCSP value: %w", err)
			}
			ov.CreateElement("xades:EncapsulatedOCSPValue").SetText(base64.StdEncoding.EncodeToString(der))
		}
	}
	return rv, nil
}

// parseCertificateValues parses xades:CertificateValues into the embedded certificates. Each
// EncapsulatedX509Certificate must decode to a DER X.509 certificate (INV-XADES-VALUE-WELLFORMED);
// OtherCertificate (a future-format placeholder) is ignored.
func parseCertificateValues(usp *etree.Element) ([]*x509.Certificate, error) {
	return parseCertificateValuesOpts(usp, false)
}

func parseCertificateValuesOpts(usp *etree.Element, allowLegacy bool) ([]*x509.Certificate, error) {
	cvs := xadesChildrenOpts(usp, "CertificateValues", allowLegacy)
	if len(cvs) == 0 {
		return nil, nil
	}
	if len(cvs) > 1 {
		return nil, fmt.Errorf("xmldsig: %d CertificateValues elements, want at most 1", len(cvs))
	}
	return parseEncapsulatedCertsOpts(cvs[0], allowLegacy)
}

// parseEncapsulatedCerts parses the EncapsulatedX509Certificate children of a CertificateValues
// element (cv). Each must decode to a well-formed DER certificate (INV-XADES-VALUE-WELLFORMED).
func parseEncapsulatedCerts(cv *etree.Element) ([]*x509.Certificate, error) {
	return parseEncapsulatedCertsOpts(cv, false)
}

func parseEncapsulatedCertsOpts(cv *etree.Element, allowLegacy bool) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for _, e := range xadesChildrenOpts(cv, "EncapsulatedX509Certificate", allowLegacy) {
		der, err := decodeBase64Element(e)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: EncapsulatedX509Certificate: %w", err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: EncapsulatedX509Certificate: %w", err)
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

// certificateValueUnion returns the certificates embedded in the signature's CertificateValues
// (XAdES B-LT) — the EN 319 102-1 §5.2.6 "Other Certificates" offered as intermediate candidates
// when validating the signing certificate's chain. Returns nil for a non-XAdES signature.
func certificateValueUnion(sigEl *etree.Element) ([]*x509.Certificate, error) {
	return certificateValueUnionOpts(sigEl, false)
}

func certificateValueUnionOpts(sigEl *etree.Element, allowLegacy bool) ([]*x509.Certificate, error) {
	qps := findAllQualifyingPropertiesOpts(sigEl, allowLegacy)
	if len(qps) == 0 {
		return nil, nil
	}
	if len(qps) > 1 {
		return nil, fmt.Errorf("xmldsig: %d QualifyingProperties elements, want at most 1", len(qps))
	}
	ups := xadesChildrenOpts(qps[0], "UnsignedProperties", allowLegacy)
	if len(ups) > 1 {
		return nil, fmt.Errorf("xmldsig: %d UnsignedProperties elements, want at most 1", len(ups))
	}
	if len(ups) == 0 {
		return nil, nil
	}
	usps := xadesChildrenOpts(ups[0], "UnsignedSignatureProperties", allowLegacy)
	if len(usps) > 1 {
		return nil, fmt.Errorf("xmldsig: %d UnsignedSignatureProperties elements, want at most 1", len(usps))
	}
	if len(usps) == 0 {
		return nil, nil
	}
	return parseCertificateValuesOpts(usps[0], allowLegacy)
}

// parseRevocationValues parses xades:RevocationValues into the embedded CRLs and OCSP responses.
// Each value must decode to a DER object of its declared type (INV-XADES-VALUE-WELLFORMED);
// OtherValues (a future-format placeholder) is ignored.
func parseRevocationValues(usp *etree.Element) ([]*x509.RevocationList, []*ocsp.Response, error) {
	return parseRevocationValuesOpts(usp, false)
}

func parseRevocationValuesOpts(usp *etree.Element, allowLegacy bool) ([]*x509.RevocationList, []*ocsp.Response, error) {
	rvs := xadesChildrenOpts(usp, "RevocationValues", allowLegacy)
	if len(rvs) == 0 {
		return nil, nil, nil
	}
	if len(rvs) > 1 {
		return nil, nil, fmt.Errorf("xmldsig: %d RevocationValues elements, want at most 1", len(rvs))
	}
	return parseEncapsulatedRevocationOpts(rvs[0], allowLegacy)
}

// parseEncapsulatedRevocation parses the CRLValues / OCSPValues of a RevocationValues element (rv)
// into CRLs and OCSP responses (INV-XADES-VALUE-WELLFORMED). OtherValues is ignored.
func parseEncapsulatedRevocation(rv *etree.Element) ([]*x509.RevocationList, []*ocsp.Response, error) {
	return parseEncapsulatedRevocationOpts(rv, false)
}

func parseEncapsulatedRevocationOpts(rv *etree.Element, allowLegacy bool) ([]*x509.RevocationList, []*ocsp.Response, error) {
	if others := xadesChildrenOpts(rv, "OtherValues", allowLegacy); len(others) > 1 {
		return nil, nil, fmt.Errorf("xmldsig: %d OtherValues elements, want at most 1", len(others))
	}
	crlContainers := xadesChildrenOpts(rv, "CRLValues", allowLegacy)
	if len(crlContainers) > 1 {
		return nil, nil, fmt.Errorf("xmldsig: %d CRLValues elements, want at most 1", len(crlContainers))
	}
	var crls []*x509.RevocationList
	if len(crlContainers) == 1 {
		for _, e := range xadesChildrenOpts(crlContainers[0], "EncapsulatedCRLValue", allowLegacy) {
			der, err := decodeBase64Element(e)
			if err != nil {
				return nil, nil, fmt.Errorf("xmldsig: EncapsulatedCRLValue: %w", err)
			}
			crl, err := x509.ParseRevocationList(der)
			if err != nil {
				return nil, nil, fmt.Errorf("xmldsig: EncapsulatedCRLValue: %w", err)
			}
			crls = append(crls, crl)
		}
	}
	ocspContainers := xadesChildrenOpts(rv, "OCSPValues", allowLegacy)
	if len(ocspContainers) > 1 {
		return nil, nil, fmt.Errorf("xmldsig: %d OCSPValues elements, want at most 1", len(ocspContainers))
	}
	var ocsps []*ocsp.Response
	if len(ocspContainers) == 1 {
		for _, e := range xadesChildrenOpts(ocspContainers[0], "EncapsulatedOCSPValue", allowLegacy) {
			der, err := decodeBase64Element(e)
			if err != nil {
				return nil, nil, fmt.Errorf("xmldsig: EncapsulatedOCSPValue: %w", err)
			}
			resp, err := ocsp.ParseResponse(der, nil)
			if err != nil {
				return nil, nil, fmt.Errorf("xmldsig: EncapsulatedOCSPValue: %w", err)
			}
			ocsps = append(ocsps, resp)
		}
	}
	return crls, ocsps, nil
}

// validateRefValueConsistency enforces INV-XADES-REF-VALUE-MATCH: where a CompleteCertificateRefs /
// CompleteRevocationRefs reference and an embedded CertificateValues / RevocationValues object share
// an identity, their digests must agree — otherwise a value was substituted after the (timestamped)
// references were fixed. A reference whose identity matches no embedded value is not checked here
// (it may be satisfied by ds:KeyInfo, the SigningCertificate, or external material — resolved in
// baseline verification); matching is conservative to avoid false rejections of foreign-formatted
// identifiers.
//
// Matching strength differs by identifier: certificates match on the IssuerSerialV2 DER (or V1
// issuer+serial), so cert substitution is caught regardless of producer. CRL/OCSP identities are
// string-formatted (issuer DN, responder DN, RFC 3339 time); they round-trip exactly for
// signatures this library produced, but a differently-formatted FOREIGN identifier falls through
// to "no confident match" (skipped, never falsely rejected).
//
// This is a cheap consistency check, not the load-bearing defence: the "drop the reference and
// substitute the value" variant (no reference left to disagree with) is covered without it, because
// a substituted certificate must still chain to a configured trust anchor (validateChain offers the
// CertificateValues as intermediate candidates), the signing certificate is pinned by the signed
// SigningCertificate(V2) binding, a SignatureTimeStamp/SigAndRefsTimeStamp imprint over the
// references catches a dropped reference (ErrTimestampImprintMismatch), and embedded revocation
// values are only honoured when signature-verified against the issuer (certRevocationStatus).
func validateRefValueConsistency(out *XAdESResult) error {
	for _, ref := range out.CertificateRefs {
		for _, cert := range out.EmbeddedCertificates {
			ok, err := certRefMatchesCert(ref.el, cert)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			if err := assertDigest(ref.DigestMethod, ref.DigestValue, cert.Raw, "CompleteCertificateRefs/CertificateValues certificate"); err != nil {
				return err
			}
		}
	}
	for _, ref := range out.RevocationRefs {
		if ref.DigestValue == nil { // OCSPRef DigestAlgAndValue is optional; nothing to check
			continue
		}
		switch ref.Kind {
		case "CRL":
			for _, crl := range out.EmbeddedCRLs {
				if !crlRefMatchesCRL(ref.el, crl) {
					continue
				}
				if err := assertDigest(ref.DigestMethod, ref.DigestValue, crl.Raw, "CRLRef/EncapsulatedCRLValue"); err != nil {
					return err
				}
			}
		case "OCSP":
			for _, resp := range out.EmbeddedOCSPs {
				if !ocspRefMatchesResponse(ref.el, resp) {
					continue
				}
				if err := assertDigest(ref.DigestMethod, ref.DigestValue, resp.Raw, "OCSPRef/EncapsulatedOCSPValue"); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// assertDigest recomputes digest(method, der) and requires it to equal want.
func assertDigest(method AlgorithmID, want, der []byte, what string) error {
	sum, err := digest(method, der)
	if err != nil {
		return err
	}
	if !bytes.Equal(sum, want) {
		return fmt.Errorf("xmldsig: %s digest mismatch (INV-XADES-REF-VALUE-MATCH)", what)
	}
	return nil
}

// certRefMatchesCert reports whether a xades:Cert reference identifies cert. The match is on the
// IssuerSerialV2 (the ESS IssuerSerial DER, compared by decoded bytes) or the V1 IssuerSerial
// (X509IssuerName + X509SerialNumber).
func certRefMatchesCert(refEl *etree.Element, cert *x509.Certificate) (bool, error) {
	if v2 := xadesChildOpts(refEl, "IssuerSerialV2", true); v2 != nil {
		if cert == nil || cert.SerialNumber == nil || len(cert.RawIssuer) == 0 {
			return false, fmt.Errorf("xmldsig: certificate missing issuer or serial for IssuerSerialV2")
		}
		got, err := decodeBase64Element(v2)
		if err != nil {
			return false, nil // unparsable identifier ⇒ not a confident match
		}
		if _, _, err := parseIssuerSerialV2DER(got); err != nil {
			return false, nil
		}
		return issuerSerialV2MatchesCert(got, cert) == nil, nil
	}
	if is := xadesChildOpts(refEl, "IssuerSerial", true); is != nil {
		if cert == nil || cert.SerialNumber == nil {
			return false, nil
		}
		issuer := childElem(is, NamespaceDS, "X509IssuerName")
		serial := childElem(is, NamespaceDS, "X509SerialNumber")
		if issuer == nil || serial == nil {
			return false, nil
		}
		issText, err := simpleElementText(issuer)
		if err != nil {
			return false, nil
		}
		serText, err := simpleElementText(serial)
		if err != nil {
			return false, nil
		}
		sn, err := parseXSDDecimalInteger(serText)
		if err != nil {
			return false, nil
		}
		return strings.TrimSpace(issText) == cert.Issuer.String() &&
			sn.Cmp(cert.SerialNumber) == 0, nil
	}
	return false, nil
}

// crlRefMatchesCRL reports whether a xades:CRLRef identifies crl, by issuer and CRL number (both
// required for a confident match, since an issuer can publish many CRLs).
func crlRefMatchesCRL(refEl *etree.Element, crl *x509.RevocationList) bool {
	id := xadesChildOpts(refEl, "CRLIdentifier", true)
	if id == nil {
		return false
	}
	issuer := xadesChildOpts(id, "Issuer", true)
	number := xadesChildOpts(id, "Number", true)
	if issuer == nil || number == nil || crl.Number == nil {
		return false
	}
	issText, err := simpleElementText(issuer)
	if err != nil {
		return false
	}
	numText, err := simpleElementText(number)
	if err != nil {
		return false
	}
	return strings.TrimSpace(issText) == crl.Issuer.String() &&
		strings.TrimSpace(numText) == crl.Number.String()
}

// ocspRefMatchesResponse reports whether a xades:OCSPRef identifies resp, by responder identity and
// production time.
func ocspRefMatchesResponse(refEl *etree.Element, resp *ocsp.Response) bool {
	id := xadesChildOpts(refEl, "OCSPIdentifier", true)
	if id == nil {
		return false
	}
	// RFC 3339 second precision is applied on both build (buildOCSPRef) and here, so any sub-second
	// component truncates identically and cannot cause a spurious mismatch.
	producedAt := xadesChildOpts(id, "ProducedAt", true)
	if producedAt == nil {
		return false
	}
	paText, err := simpleElementText(producedAt)
	if err != nil || strings.TrimSpace(paText) != resp.ProducedAt.UTC().Format(time.RFC3339) {
		return false
	}
	rid := xadesChildOpts(id, "ResponderID", true)
	if rid == nil {
		return false
	}
	if byKey := xadesChildOpts(rid, "ByKey", true); byKey != nil {
		bkText, err := simpleElementText(byKey)
		return err == nil && strings.TrimSpace(bkText) == base64.StdEncoding.EncodeToString(resp.ResponderKeyHash)
	}
	if byName := xadesChildOpts(rid, "ByName", true); byName != nil && len(resp.RawResponderName) > 0 {
		bnText, err := simpleElementText(byName)
		return err == nil && strings.TrimSpace(bnText) == responderName(resp.RawResponderName)
	}
	return false
}

// responderName formats a DER-encoded OCSP responder Name the same way buildOCSPRef writes it
// (a pkix.RDNSequence String). Returns "" if the name does not parse, so an unmatchable identity
// is treated as no match rather than a false positive.
func responderName(raw []byte) string {
	var name pkix.RDNSequence
	if _, err := asn1.Unmarshal(raw, &name); err != nil {
		return ""
	}
	return name.String()
}
