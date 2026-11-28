package xmldsig

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/beevik/etree"
)

// XAdES namespaces and the version-independent property identifiers (EN 319 132-1 §6.3.1).
const (
	// NamespaceXAdES122 is the legacy ETSI TS 101 903 v1.2.2 namespace emitted by older Spanish
	// Facturae / @firma stacks; accepted during verification only when Policy.AllowLegacyXAdES is set.
	NamespaceXAdES122 = "http://uri.etsi.org/01903/v1.2.2#"
	// NamespaceXAdES is the ETSI TS 101 903 v1.3.2 namespace; conventional prefix "xades".
	NamespaceXAdES = "http://uri.etsi.org/01903/v1.3.2#"
	// NamespaceXAdES141 is the v1.4.1 additions namespace; conventional prefix "xadesv141".
	NamespaceXAdES141 = "http://uri.etsi.org/01903/v1.4.1#"
	// XAdESSignedPropertiesType is the ds:Reference/@Type that marks the reference covering
	// xades:SignedProperties. It is version-independent (no /v1.x.y) — INV-XADES-SIGNEDPROPS-COVERED.
	XAdESSignedPropertiesType = "http://uri.etsi.org/01903#SignedProperties"
	// XAdESCounterSignatureType marks a ds:Reference of a counter-signature.
	XAdESCounterSignatureType = "http://uri.etsi.org/01903#CountersignedSignature"
	// ManifestReferenceType is the ds:Reference/@Type of a reference pointing at a ds:Manifest
	// (xmldsig-core1 §5.1): core validation verifies the digest OVER the manifest element, not the
	// manifest's inner references.
	ManifestReferenceType = "http://www.w3.org/2000/09/xmldsig#Manifest"

	xades122SignedPropertiesType = "http://uri.etsi.org/01903/v1.2.2#SignedProperties"
	xades132SignedPropertiesType = "http://uri.etsi.org/01903/v1.3.2#SignedProperties"
	xades141SignedPropertiesType = "http://uri.etsi.org/01903/v1.4.1#SignedProperties"
)

func isXAdESNamespace(ns string, allowLegacy bool) bool {
	return ns == NamespaceXAdES || ns == NamespaceXAdES141 || (allowLegacy && ns == NamespaceXAdES122)
}

func isSignedPropertiesType(typ string, allowLegacy bool) bool {
	if typ == XAdESSignedPropertiesType {
		return true
	}
	if !allowLegacy {
		return false
	}
	return typ == xades122SignedPropertiesType || typ == xades132SignedPropertiesType || typ == xades141SignedPropertiesType
}

func isAnySignedPropertiesType(typ string) bool {
	return isSignedPropertiesType(typ, true)
}

// parseXSDDateTime parses an XML Schema §3.2.7 xsd:dateTime value (used by xades:SigningTime,
// TS 101 903 §7.2.1 / EN 319 132-1 §5.2.1). It accepts RFC 3339 timestamps with an explicit
// timezone designator ('Z' or ±hh:mm) as well as valid timezone-less xsd:dateTime values
// (2006-01-02T15:04:05[.999999999]), interpreting timezone-less values in UTC.
func parseXSDDateTime(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	tIdx := strings.IndexByte(s, 'T')
	if tIdx < 0 || len(s) < tIdx+9 {
		return time.Time{}, fmt.Errorf("invalid xsd:dateTime %q", raw)
	}
	if strings.HasSuffix(s, "z") {
		return time.Time{}, fmt.Errorf("invalid lowercase timezone in xsd:dateTime %q", raw)
	}
	pos := tIdx + 9 // right after hh:mm:ss
	if pos < len(s) && s[pos] == '.' {
		dStart := pos + 1
		dEnd := dStart
		for dEnd < len(s) && s[dEnd] >= '0' && s[dEnd] <= '9' {
			dEnd++
		}
		if dEnd == dStart {
			return time.Time{}, fmt.Errorf("empty fractional seconds in xsd:dateTime %q", raw)
		}
		if dEnd-dStart > 9 {
			s = s[:dStart+9] + s[dEnd:]
			pos = dStart + 9
		} else {
			pos = dEnd
		}
	}
	if pos == len(s) {
		return time.ParseInLocation("2006-01-02T15:04:05.999999999", s, time.UTC)
	}
	return time.Parse(time.RFC3339Nano, s)
}

// XAdESProperties configures the signed qualifying properties of a XAdES-BES/EPES signature.
// A nil *XAdESProperties on a Signer produces a plain XML-DSig signature. When set, the Signer
// requires a certificate (for SigningCertificate) and gives the ds:Signature an Id.
type XAdESProperties struct {
	// SigningTime, when non-zero, is emitted as xades:SigningTime (rendered in UTC, xsd:dateTime).
	SigningTime time.Time
	// SigningCertificateV1 selects the legacy SigningCertificate form (X509IssuerName DN string +
	// serial). The default (false) emits SigningCertificateV2 with IssuerSerialV2 (DER ESS
	// IssuerSerial), avoiding the DN-string canonicalization ambiguity (EN 319 132-1 §5.2).
	SigningCertificateV1 bool
	// CertDigestMethod is the digest algorithm for the SigningCertificate CertDigest; defaults
	// to the Signer's DigestMethod.
	CertDigestMethod AlgorithmID

	// SignaturePolicy, when non-nil, emits a xades:SignaturePolicyIdentifier, making the
	// signature XAdES-EPES rather than -BES (EN 319 132-1 §6).
	SignaturePolicy *SignaturePolicy
	// DataObjectFormats and CommitmentTypes populate xades:SignedDataObjectProperties.
	DataObjectFormats []DataObjectFormat
	CommitmentTypes   []CommitmentType
	// DataObjectTimeStamps are signed timestamps over the data objects, built at signing time;
	// they require the Signer's TSA client.
	DataObjectTimeStamps []DataObjectTimeStamp
}

// augmentRequestForXAdES weaves the XAdES qualifying properties into a signing request: it
// assigns the Signature an Id, builds the QualifyingProperties ds:Object, and appends the
// SignedProperties ds:Reference so SignedProperties is signed (INV-XADES-SIGNEDPROPS-COVERED).
func augmentRequestForXAdES(cfg config, req *signRequest) error {
	if len(cfg.certs) == 0 {
		return errors.New("xmldsig: XAdES signature requires a certificate (Signer.Certs)")
	}
	if req.id == "" {
		req.id = genID("xmldsig-sig")
	}
	signedPropsID := genID("xmldsig-signedprops")
	qp, err := buildQualifyingProperties(cfg, req.id, signedPropsID)
	if err != nil {
		return err
	}
	// QualifyingProperties lives inside a ds:Object (EN 319 132-1 §6.3.1).
	obj := etree.NewElement("ds:Object")
	obj.AddChild(qp)
	req.objects = append(req.objects, obj)
	req.references = append(req.references, RefSpec{
		URI:          "#" + signedPropsID,
		Type:         XAdESSignedPropertiesType,
		Transforms:   []TransformSpec{{Algorithm: cfg.canonicalization, InclusivePrefixes: cfg.inclusivePrefixes}},
		DigestMethod: cfg.digestMethod,
	})
	return nil
}

// buildQualifyingProperties constructs the xades:QualifyingProperties element (targeting the
// signature) with its signed SignedProperties.
func buildQualifyingProperties(cfg config, sigID, signedPropsID string) (*etree.Element, error) {
	qp := etree.NewElement("xades:QualifyingProperties")
	qp.CreateAttr("xmlns:xades", NamespaceXAdES)
	qp.CreateAttr(attrTarget, "#"+sigID)

	sp := qp.CreateElement("xades:SignedProperties")
	sp.CreateAttr(attrID, signedPropsID)
	ssp := sp.CreateElement("xades:SignedSignatureProperties")
	if !cfg.xades.SigningTime.IsZero() {
		ssp.CreateElement("xades:SigningTime").SetText(cfg.xades.SigningTime.UTC().Format(time.RFC3339))
	}
	sc, err := buildSigningCertificate(cfg)
	if err != nil {
		return nil, err
	}
	ssp.AddChild(sc)
	if cfg.xades.SignaturePolicy != nil {
		spi, err := buildSignaturePolicyIdentifier(cfg.xades.SignaturePolicy)
		if err != nil {
			return nil, err
		}
		ssp.AddChild(spi)
	}

	// SignedDataObjectProperties is a sibling of SignedSignatureProperties, after it.
	sdop, err := buildSignedDataObjectProperties(cfg)
	if err != nil {
		return nil, err
	}
	if sdop != nil {
		sp.AddChild(sdop)
	}
	return qp, nil
}

// buildSigningCertificate builds the xades:SigningCertificate(V2) element binding the signer's
// leaf certificate via its DER digest and issuer/serial (INV-XADES-SIGNINGCERT-BINDING).
func buildSigningCertificate(cfg config) (*etree.Element, error) {
	digestMethod := cfg.xades.CertDigestMethod
	if digestMethod == "" {
		digestMethod = cfg.digestMethod
	}
	certEl, err := buildCert(cfg.certs[0], digestMethod, cfg.xades.SigningCertificateV1)
	if err != nil {
		return nil, err
	}
	name := "xades:SigningCertificateV2"
	if cfg.xades.SigningCertificateV1 {
		name = "xades:SigningCertificate"
	}
	sc := etree.NewElement(name)
	sc.AddChild(certEl)
	return sc, nil
}

// buildDigestElement builds a xades digest element (CertDigest, DigestAlgAndValue): a
// ds:DigestMethod + ds:DigestValue pair.
func buildDigestElement(name string, digestMethod AlgorithmID, value []byte) *etree.Element {
	el := etree.NewElement("xades:" + name)
	el.CreateElement("ds:DigestMethod").CreateAttr(attrAlgorithm, string(digestMethod))
	el.CreateElement("ds:DigestValue").SetText(base64.StdEncoding.EncodeToString(value))
	return el
}

// buildCert builds a xades:Cert (CertDigest + IssuerSerial[V2]) referencing cert — shared by
// SigningCertificate and CompleteCertificateRefs.
func buildCert(cert *x509.Certificate, digestMethod AlgorithmID, v1 bool) (*etree.Element, error) {
	sum, err := digest(digestMethod, cert.Raw)
	if err != nil {
		return nil, fmt.Errorf("xmldsig: certificate digest: %w", err)
	}
	certEl := etree.NewElement("xades:Cert")
	certEl.AddChild(buildDigestElement("CertDigest", digestMethod, sum))
	if v1 {
		is := certEl.CreateElement("xades:IssuerSerial")
		is.CreateElement("ds:X509IssuerName").SetText(cert.Issuer.String())
		is.CreateElement("ds:X509SerialNumber").SetText(cert.SerialNumber.String())
	} else {
		der, err := essIssuerSerialDER(cert)
		if err != nil {
			return nil, err
		}
		certEl.CreateElement("xades:IssuerSerialV2").SetText(base64.StdEncoding.EncodeToString(der))
	}
	return certEl, nil
}

// essIssuerSerialDER encodes the certificate's issuer and serial as a DER RFC 5035 IssuerSerial
// (the content of xades:IssuerSerialV2): SEQUENCE { issuer GeneralNames, serialNumber INTEGER }
// where the issuer is a single directoryName GeneralName ([4] EXPLICIT Name).
func essIssuerSerialDER(cert *x509.Certificate) ([]byte, error) {
	// GeneralName directoryName [4] EXPLICIT Name — the explicit context tag wraps the issuer's
	// DER-encoded Name (cert.RawIssuer).
	directoryName := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: cert.RawIssuer}
	gnDER, err := asn1.Marshal(directoryName)
	if err != nil {
		return nil, fmt.Errorf("xmldsig: IssuerSerialV2 GeneralName: %w", err)
	}
	generalNames := asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: gnDER}
	type issuerSerial struct {
		Issuer       asn1.RawValue
		SerialNumber *big.Int
	}
	der, err := asn1.Marshal(issuerSerial{Issuer: generalNames, SerialNumber: cert.SerialNumber})
	if err != nil {
		return nil, fmt.Errorf("xmldsig: IssuerSerialV2: %w", err)
	}
	return der, nil
}

// xadesChild returns the first child of el with the given local name in the standard XAdES
// namespaces (v1.3.2 or v1.4.1), or nil. It is nil-safe so nested lookups can chain.
func xadesChild(el *etree.Element, local string) *etree.Element {
	return xadesChildOpts(el, local, false)
}

func xadesChildOpts(el *etree.Element, local string, allowLegacy bool) *etree.Element {
	if el == nil {
		return nil
	}
	for _, tok := range el.Child {
		if c, ok := tok.(*etree.Element); ok && c.Tag == local && isXAdESNamespace(c.NamespaceURI(), allowLegacy) {
			return c
		}
	}
	return nil
}

// xadesChildren returns all children of el with the given local name in the standard XAdES
// namespaces (v1.3.2 or v1.4.1), in document order.
func xadesChildren(el *etree.Element, local string) []*etree.Element {
	return xadesChildrenOpts(el, local, false)
}

func xadesChildrenOpts(el *etree.Element, local string, allowLegacy bool) []*etree.Element {
	if el == nil {
		return nil
	}
	var out []*etree.Element
	for _, tok := range el.Child {
		if c, ok := tok.(*etree.Element); ok && c.Tag == local && isXAdESNamespace(c.NamespaceURI(), allowLegacy) {
			out = append(out, c)
		}
	}
	return out
}

// findQualifyingProperties returns the xades:QualifyingProperties carried in one of the
// signature's ds:Object elements, or nil if the signature is not XAdES.
func findQualifyingProperties(sigEl *etree.Element) *etree.Element {
	return findQualifyingPropertiesOpts(sigEl, false)
}

func findQualifyingPropertiesOpts(sigEl *etree.Element, allowLegacy bool) *etree.Element {
	for _, obj := range childElems(sigEl, NamespaceDS, elemObject) {
		if qp := xadesChildOpts(obj, "QualifyingProperties", allowLegacy); qp != nil {
			return qp
		}
	}
	return nil
}

func findAllQualifyingPropertiesOpts(sigEl *etree.Element, allowLegacy bool) []*etree.Element {
	var out []*etree.Element
	for _, obj := range childElems(sigEl, NamespaceDS, elemObject) {
		out = append(out, xadesChildrenOpts(obj, "QualifyingProperties", allowLegacy)...)
	}
	return out
}

// validateXAdESCardinality enforces XAdES schema maxOccurs="1" bounds on QualifyingProperties and
// its singleton property containers/elements, returning the single QualifyingProperties element.
func validateXAdESCardinality(sigEl *etree.Element, allowLegacy bool) (*etree.Element, error) {
	qps := findAllQualifyingPropertiesOpts(sigEl, allowLegacy)
	if len(qps) == 0 {
		return nil, errors.New("xmldsig: not a XAdES signature (no QualifyingProperties)")
	}
	if len(qps) > 1 {
		return nil, fmt.Errorf("xmldsig: %d QualifyingProperties elements, want at most 1", len(qps))
	}
	qp := qps[0]

	atMostOne := func(parent *etree.Element, local string) (*etree.Element, error) {
		els := xadesChildrenOpts(parent, local, allowLegacy)
		if len(els) > 1 {
			return nil, fmt.Errorf("xmldsig: %d %s elements, want at most 1", len(els), local)
		}
		if len(els) == 1 {
			return els[0], nil
		}
		return nil, nil
	}

	checkRevocationValues := func(rv *etree.Element) error {
		if rv == nil {
			return nil
		}
		for _, sub := range []string{"CRLValues", "OCSPValues", "OtherValues"} {
			if _, err := atMostOne(rv, sub); err != nil {
				return err
			}
		}
		return nil
	}
	checkValidationDataContainer := func(vd *etree.Element) error {
		if _, err := atMostOne(vd, "CertificateValues"); err != nil {
			return err
		}
		rv, err := atMostOne(vd, "RevocationValues")
		if err != nil {
			return err
		}
		return checkRevocationValues(rv)
	}

	sp, err := atMostOne(qp, "SignedProperties")
	if err != nil {
		return nil, err
	}
	if sp != nil {
		ssp, err := atMostOne(sp, "SignedSignatureProperties")
		if err != nil {
			return nil, err
		}
		if _, err := atMostOne(sp, "SignedDataObjectProperties"); err != nil {
			return nil, err
		}
		if ssp != nil {
			for _, name := range []string{
				"SigningTime",
				"SigningCertificate",
				"SigningCertificateV2",
				"SignaturePolicyIdentifier",
				"SignatureProductionPlace",
				"SignatureProductionPlaceV2",
				"SignerRole",
				"SignerRoleV2",
			} {
				if _, err := atMostOne(ssp, name); err != nil {
					return nil, err
				}
			}
		}
	}

	up, err := atMostOne(qp, "UnsignedProperties")
	if err != nil {
		return nil, err
	}
	if up != nil {
		usp, err := atMostOne(up, "UnsignedSignatureProperties")
		if err != nil {
			return nil, err
		}
		if _, err := atMostOne(up, "UnsignedDataObjectProperties"); err != nil {
			return nil, err
		}
		if usp != nil {
			for _, certRefsContainer := range []string{
				"CompleteCertificateRefs",
				"CompleteCertificateRefsV2",
				"AttributeCertificateRefs",
				"AttributeCertificateRefsV2",
			} {
				el, err := atMostOne(usp, certRefsContainer)
				if err != nil {
					return nil, err
				}
				if el != nil {
					if _, err := atMostOne(el, "CertRefs"); err != nil {
						return nil, err
					}
				}
			}
			for _, revRefsContainer := range []string{
				"CompleteRevocationRefs",
				"AttributeRevocationRefs",
			} {
				el, err := atMostOne(usp, revRefsContainer)
				if err != nil {
					return nil, err
				}
				if el != nil {
					for _, sub := range []string{"CRLRefs", "OCSPRefs", "OtherRefs"} {
						if _, err := atMostOne(el, sub); err != nil {
							return nil, err
						}
					}
				}
			}
			if _, err := atMostOne(usp, "CertificateValues"); err != nil {
				return nil, err
			}
			if rv, err := atMostOne(usp, "RevocationValues"); err != nil {
				return nil, err
			} else if err := checkRevocationValues(rv); err != nil {
				return nil, err
			}
			if _, err := atMostOne(usp, "AttrAuthoritiesCertValues"); err != nil {
				return nil, err
			}
			if arv, err := atMostOne(usp, "AttributeRevocationValues"); err != nil {
				return nil, err
			} else if err := checkRevocationValues(arv); err != nil {
				return nil, err
			}
			if _, err := atMostOne(usp, "SignaturePolicyStore"); err != nil {
				return nil, err
			}
			for _, vdName := range []string{"TimeStampValidationData", "AnyValidationData"} {
				for _, vd := range xadesChildrenOpts(usp, vdName, allowLegacy) {
					if err := checkValidationDataContainer(vd); err != nil {
						return nil, err
					}
				}
			}
		}
	}
	return qp, nil
}
