package xmldsig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"

	"github.com/beevik/etree"
)

// KeyInfo is a typed view of ds:KeyInfo (xmldsig-core1 §4.5). Parsing extracts the
// content but confers NO trust: a key here is trusted only after binding to a trust anchor
// (certificate chain or pinned key) by the verifier (INV-KEYINFO-UNTRUSTED).
type KeyInfo struct {
	el               *etree.Element
	Id               string
	KeyNames         []string
	KeyValue         crypto.PublicKey // parsed ds:KeyValue public key (RSA/DSA/EC), or nil
	X509Data         []*X509Data
	RetrievalMethods []*RetrievalMethod
}

// X509Data is a typed view of a ds:X509Data element.
type X509Data struct {
	el            *etree.Element
	Certificates  []*x509.Certificate
	SubjectNames  []string       // ds:X509SubjectName (RFC 4514 DN strings)
	IssuerSerials []IssuerSerial // ds:X509IssuerSerial
	SKIs          [][]byte       // ds:X509SKI (raw subject key identifier octets)
	CRLs          [][]byte       // ds:X509CRL (DER)
	Digests       []X509Digest   // dsig11:X509Digest
}

// IssuerSerial is a ds:X509IssuerSerial (issuer distinguished name + serial number).
type IssuerSerial struct {
	IssuerName   string
	SerialNumber *big.Int
}

// X509Digest is a dsig11:X509Digest (a digest over a certificate's DER encoding).
type X509Digest struct {
	Algorithm AlgorithmID
	Value     []byte
}

// RetrievalMethod is a ds:RetrievalMethod (a pointer to key information held elsewhere). It is
// parsed but never dereferenced by default (docs/specs/security.md §5).
type RetrievalMethod struct {
	el   *etree.Element
	URI  string
	Type string
}

// parseKeyInfo parses a ds:KeyInfo element into a KeyInfo.
func parseKeyInfo(el *etree.Element) (*KeyInfo, error) {
	ki := &KeyInfo{el: el, Id: unprefixedAttr(el, attrID)}

	for _, kn := range childElems(el, NamespaceDS, "KeyName") {
		knText, err := simpleElementText(kn)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: KeyName: %w", err)
		}
		ki.KeyNames = append(ki.KeyNames, strings.TrimSpace(knText))
	}

	if kvs := childElems(el, NamespaceDS, "KeyValue"); len(kvs) > 0 {
		key, err := parseKeyValue(kvs[0])
		if err != nil {
			return nil, err
		}
		ki.KeyValue = key
	}

	for _, xd := range childElems(el, NamespaceDS, "X509Data") {
		d, err := parseX509Data(xd)
		if err != nil {
			return nil, err
		}
		ki.X509Data = append(ki.X509Data, d)
	}

	for _, rm := range childElems(el, NamespaceDS, "RetrievalMethod") {
		ki.RetrievalMethods = append(ki.RetrievalMethods, &RetrievalMethod{
			el:   rm,
			URI:  unprefixedAttr(rm, attrURI),
			Type: unprefixedAttr(rm, attrType),
		})
	}
	return ki, nil
}

// parseKeyValue parses a ds:KeyValue into its public key.
func parseKeyValue(el *etree.Element) (crypto.PublicKey, error) {
	if v := childElem(el, NamespaceDS, "RSAKeyValue"); v != nil {
		return parseRSAKeyValue(v)
	}
	if v := childElem(el, NamespaceDS, "DSAKeyValue"); v != nil {
		return parseDSAKeyValue(v)
	}
	if v := childElem(el, NamespaceDSig11, "ECKeyValue"); v != nil {
		return parseECKeyValue(v)
	}
	return nil, fmt.Errorf("xmldsig: KeyValue has no recognized key (RSA/DSA/EC)")
}

// parseX509Data parses a ds:X509Data. It fails closed on any malformed certificate/CRL/digest
// (a strict-parse choice: a signature carrying malformed key material is rejected at parse time
// rather than partially accepted).
func parseX509Data(el *etree.Element) (*X509Data, error) {
	d := &X509Data{el: el}
	for _, c := range childElems(el, NamespaceDS, "X509Certificate") {
		der, err := decodeBase64Element(c)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: X509Certificate: %w", err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: X509Certificate: %w", err)
		}
		d.Certificates = append(d.Certificates, cert)
	}
	for _, c := range childElems(el, NamespaceDS, "X509SubjectName") {
		subText, err := simpleElementText(c)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: X509SubjectName: %w", err)
		}
		d.SubjectNames = append(d.SubjectNames, strings.TrimSpace(subText))
	}
	for _, c := range childElems(el, NamespaceDS, "X509IssuerSerial") {
		name := childElem(c, NamespaceDS, "X509IssuerName")
		serial := childElem(c, NamespaceDS, "X509SerialNumber")
		if name == nil || serial == nil {
			return nil, fmt.Errorf("xmldsig: X509IssuerSerial missing IssuerName or SerialNumber")
		}
		nameText, err := simpleElementText(name)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: X509IssuerName: %w", err)
		}
		serialText, err := simpleElementText(serial)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: X509SerialNumber: %w", err)
		}
		n, err := parseXSDDecimalInteger(serialText)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: X509SerialNumber %q is not an integer", serialText)
		}
		d.IssuerSerials = append(d.IssuerSerials, IssuerSerial{
			IssuerName: strings.TrimSpace(nameText), SerialNumber: n,
		})
	}
	for _, c := range childElems(el, NamespaceDS, "X509SKI") {
		ski, err := decodeBase64Element(c)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: X509SKI: %w", err)
		}
		d.SKIs = append(d.SKIs, ski)
	}
	for _, c := range childElems(el, NamespaceDS, "X509CRL") {
		crl, err := decodeBase64Element(c)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: X509CRL: %w", err)
		}
		d.CRLs = append(d.CRLs, crl)
	}
	for _, c := range childElems(el, NamespaceDSig11, "X509Digest") {
		val, err := decodeBase64Element(c)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: X509Digest: %w", err)
		}
		d.Digests = append(d.Digests, X509Digest{
			Algorithm: AlgorithmID(unprefixedAttr(c, attrAlgorithm)), Value: val,
		})
	}
	return d, nil
}

// keyInfoCertificates returns every certificate across the KeyInfo's X509Data elements, in
// document order (ds:X509Data order is unconstrained — signers may emit leaf-first or root-first).
func keyInfoCertificates(ki *KeyInfo) []*x509.Certificate {
	var certs []*x509.Certificate
	for _, d := range ki.X509Data {
		certs = append(certs, d.Certificates...)
	}
	return certs
}

// buildKeyValueElement constructs a ds:KeyValue child element for an RSA or EC public key, or
// nil for a key type with no standard KeyValue encoding (e.g. Ed25519).
func buildKeyValueElement(pub crypto.PublicKey) *etree.Element {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		rkv := etree.NewElement("ds:RSAKeyValue")
		rkv.CreateElement("ds:Modulus").SetText(encodeCryptoBinary(k.N))
		rkv.CreateElement("ds:Exponent").SetText(encodeCryptoBinary(big.NewInt(int64(k.E))))
		return rkv
	case *ecdsa.PublicKey:
		oid, ok := curveOIDByName[k.Curve.Params().Name]
		if !ok {
			return nil
		}
		eckv := etree.NewElement("dsig11:ECKeyValue")
		eckv.CreateAttr("xmlns:dsig11", NamespaceDSig11)
		eckv.CreateElement("dsig11:NamedCurve").CreateAttr(attrURI, oid)
		point := elliptic.Marshal(k.Curve, k.X, k.Y) //nolint:staticcheck // ECPoint is the wire format
		eckv.CreateElement("dsig11:PublicKey").SetText(base64.StdEncoding.EncodeToString(point))
		return eckv
	default:
		return nil
	}
}
