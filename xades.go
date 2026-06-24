package xmldsig

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/beevik/etree"
)

// XAdES namespaces and the version-independent property identifiers (EN 319 132-1 §6.3.1).
const (
	// NamespaceXAdES is the ETSI TS 101 903 v1.3.2 namespace; conventional prefix "xades".
	NamespaceXAdES = "http://uri.etsi.org/01903/v1.3.2#"
	// NamespaceXAdES141 is the v1.4.1 additions namespace; conventional prefix "xadesv141".
	NamespaceXAdES141 = "http://uri.etsi.org/01903/v1.4.1#"
	// XAdESSignedPropertiesType is the ds:Reference/@Type that marks the reference covering
	// xades:SignedProperties. It is version-independent (no /v1.x.y) — INV-XADES-SIGNEDPROPS-COVERED.
	XAdESSignedPropertiesType = "http://uri.etsi.org/01903#SignedProperties"
	// XAdESCounterSignatureType marks a ds:Reference of a counter-signature (chunk 19).
	XAdESCounterSignatureType = "http://uri.etsi.org/01903#CountersignedSignature"
	// ManifestReferenceType is the ds:Reference/@Type of a reference pointing at a ds:Manifest
	// (xmldsig-core1 §5.1): core validation verifies the digest OVER the manifest element, not the
	// manifest's inner references.
	ManifestReferenceType = "http://www.w3.org/2000/09/xmldsig#Manifest"
)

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
func augmentRequestForXAdES(cfg config, req *Request) error {
	if len(cfg.certs) == 0 {
		return errors.New("xmldsig: XAdES signature requires a certificate (Signer.Certs)")
	}
	if req.Id == "" {
		req.Id = genID("xmldsig-sig")
	}
	signedPropsID := genID("xmldsig-signedprops")
	qp, err := buildQualifyingProperties(cfg, req.Id, signedPropsID)
	if err != nil {
		return err
	}
	// QualifyingProperties lives inside a ds:Object (EN 319 132-1 §6.3.1).
	obj := etree.NewElement("ds:Object")
	obj.AddChild(qp)
	req.Objects = append(req.Objects, obj)
	req.References = append(req.References, RefSpec{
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

// xadesChild returns the first child of el with the given local name in either XAdES namespace
// (v1.3.2 or v1.4.1), or nil. It is nil-safe so nested lookups can chain.
func xadesChild(el *etree.Element, local string) *etree.Element {
	if el == nil {
		return nil
	}
	if c := childElem(el, NamespaceXAdES, local); c != nil {
		return c
	}
	return childElem(el, NamespaceXAdES141, local)
}

// xadesChildren returns all children of el with the given local name in either XAdES namespace.
func xadesChildren(el *etree.Element, local string) []*etree.Element {
	if el == nil {
		return nil
	}
	out := childElems(el, NamespaceXAdES, local)
	return append(out, childElems(el, NamespaceXAdES141, local)...)
}

// findQualifyingProperties returns the xades:QualifyingProperties carried in one of the
// signature's ds:Object elements, or nil if the signature is not XAdES.
func findQualifyingProperties(sigEl *etree.Element) *etree.Element {
	for _, obj := range childElems(sigEl, NamespaceDS, elemObject) {
		if qp := xadesChild(obj, "QualifyingProperties"); qp != nil {
			return qp
		}
	}
	return nil
}
