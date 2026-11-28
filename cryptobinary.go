package xmldsig

import (
	"crypto/dsa" //nolint:staticcheck // DSA is verify-only and obsolete, but required by xmldsig-core
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"math/big"

	"github.com/beevik/etree"
)

// NamespaceDSig11 is the XML Signature 1.1 namespace (ECKeyValue, X509Digest, DSA additions).
const NamespaceDSig11 = "http://www.w3.org/2009/xmldsig11#"

// parseCryptoBinary decodes a ds:CryptoBinary value: the base64 of a minimal big-endian unsigned
// integer with no leading zero octets (xmldsig-core1 §4.5: "If the bit string contains entire
// leading octets that are zero, these MUST be removed (so the high-order octet is always
// non-zero)").
func parseCryptoBinary(s string) (*big.Int, error) {
	b, err := decodeBase64(s)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("xmldsig: empty CryptoBinary value")
	}
	if b[0] == 0 {
		return nil, fmt.Errorf("xmldsig: CryptoBinary has forbidden leading zero octet (xmldsig-core1 §4.5)")
	}
	return new(big.Int).SetBytes(b), nil
}

func parseCryptoBinaryElement(el *etree.Element) (*big.Int, error) {
	s, err := simpleElementText(el)
	if err != nil {
		return nil, err
	}
	return parseCryptoBinary(s)
}

// encodeCryptoBinary encodes a non-negative integer as a ds:CryptoBinary value.
func encodeCryptoBinary(i *big.Int) string {
	return base64.StdEncoding.EncodeToString(i.Bytes())
}

// namedCurveOIDs maps the urn:oid NamedCurve identifiers to their curves.
var namedCurveOIDs = map[string]elliptic.Curve{
	"urn:oid:1.2.840.10045.3.1.7": elliptic.P256(),
	"urn:oid:1.3.132.0.34":        elliptic.P384(),
	"urn:oid:1.3.132.0.35":        elliptic.P521(),
}

// curveOIDByName maps a curve back to its urn:oid NamedCurve identifier, for emission.
var curveOIDByName = map[string]string{
	elliptic.P256().Params().Name: "urn:oid:1.2.840.10045.3.1.7",
	elliptic.P384().Params().Name: "urn:oid:1.3.132.0.34",
	elliptic.P521().Params().Name: "urn:oid:1.3.132.0.35",
}

// parseRSAKeyValue parses a ds:RSAKeyValue into an *rsa.PublicKey.
func parseRSAKeyValue(el *etree.Element) (*rsa.PublicKey, error) {
	mod := childElem(el, NamespaceDS, "Modulus")
	exp := childElem(el, NamespaceDS, "Exponent")
	if mod == nil || exp == nil {
		return nil, fmt.Errorf("xmldsig: RSAKeyValue missing Modulus or Exponent")
	}
	n, err := parseCryptoBinaryElement(mod)
	if err != nil {
		return nil, fmt.Errorf("xmldsig: RSAKeyValue Modulus: %w", err)
	}
	e, err := parseCryptoBinaryElement(exp)
	if err != nil {
		return nil, fmt.Errorf("xmldsig: RSAKeyValue Exponent: %w", err)
	}
	if !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 {
		return nil, fmt.Errorf("xmldsig: RSAKeyValue Exponent out of range")
	}
	if n.Sign() <= 0 {
		return nil, fmt.Errorf("xmldsig: RSAKeyValue Modulus is not a positive integer")
	}
	return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
}

// parseDSAKeyValue parses a ds:DSAKeyValue into a *dsa.PublicKey (verify-only).
func parseDSAKeyValue(el *etree.Element) (*dsa.PublicKey, error) {
	field := func(name string) (*big.Int, error) {
		c := childElem(el, NamespaceDS, name)
		if c == nil {
			return nil, fmt.Errorf("xmldsig: DSAKeyValue missing %s", name)
		}
		return parseCryptoBinaryElement(c)
	}
	p, err := field("P")
	if err != nil {
		return nil, err
	}
	q, err := field("Q")
	if err != nil {
		return nil, err
	}
	g, err := field("G")
	if err != nil {
		return nil, err
	}
	y, err := field("Y")
	if err != nil {
		return nil, err
	}
	return &dsa.PublicKey{Parameters: dsa.Parameters{P: p, Q: q, G: g}, Y: y}, nil
}

// parseECKeyValue parses a dsig11:ECKeyValue (NamedCurve + uncompressed PublicKey point) into
// an *ecdsa.PublicKey.
func parseECKeyValue(el *etree.Element) (*ecdsa.PublicKey, error) {
	nc := childElem(el, NamespaceDSig11, "NamedCurve")
	if nc == nil {
		return nil, fmt.Errorf("xmldsig: ECKeyValue without NamedCurve is not supported")
	}
	uri := unprefixedAttr(nc, attrURI)
	curve, ok := namedCurveOIDs[uri]
	if !ok {
		return nil, fmt.Errorf("xmldsig: ECKeyValue unsupported NamedCurve %q", uri)
	}
	pk := childElem(el, NamespaceDSig11, "PublicKey")
	if pk == nil {
		return nil, fmt.Errorf("xmldsig: ECKeyValue missing PublicKey")
	}
	point, err := decodeBase64Element(pk)
	if err != nil {
		return nil, fmt.Errorf("xmldsig: ECKeyValue PublicKey: %w", err)
	}
	x, y := elliptic.Unmarshal(curve, point) //nolint:staticcheck // ECPoint is the wire format here
	if x == nil {
		return nil, fmt.Errorf("xmldsig: ECKeyValue PublicKey is not a valid point on %s", curve.Params().Name)
	}
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
}
