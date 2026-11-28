package xmldsig

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/beevik/etree"
)

// nsLocal reports whether el is the element {ns}local, resolving el's prefix to its namespace
// URI (so any prefix — ds, dsig, or the default — is accepted).
func nsLocal(el *etree.Element, ns, local string) bool {
	return el != nil && el.Tag == local && el.NamespaceURI() == ns
}

// unprefixedAttr returns the value of el's unprefixed attribute (Space == "") named key, or ""
// if absent. Unlike etree's SelectAttr/SelectAttrValue, which treat an empty space as a wildcard
// matching any namespace prefix, this enforces XML Namespaces §6.2 (unprefixed attributes are in
// no namespace) so a foreign-prefixed attribute such as evil:URI or evil:Algorithm is never read.
func unprefixedAttr(el *etree.Element, key string) string {
	v, _ := lookupUnprefixedAttr(el, key)
	return v
}

// lookupUnprefixedAttr returns el's unprefixed attribute value and whether the attribute was
// present (distinguishing URI="" from an absent URI attribute).
func lookupUnprefixedAttr(el *etree.Element, key string) (string, bool) {
	if el == nil {
		return "", false
	}
	for _, a := range el.Attr {
		if a.Space == "" && a.Key == key {
			return a.Value, true
		}
	}
	return "", false
}

// childElem returns the first child element {ns}local, or nil.
func childElem(parent *etree.Element, ns, local string) *etree.Element {
	if parent == nil {
		return nil
	}
	for _, tok := range parent.Child {
		if c, ok := tok.(*etree.Element); ok && nsLocal(c, ns, local) {
			return c
		}
	}
	return nil
}

// childElems returns all child elements {ns}local in document order.
func childElems(parent *etree.Element, ns, local string) []*etree.Element {
	if parent == nil {
		return nil
	}
	var out []*etree.Element
	for _, tok := range parent.Child {
		if c, ok := tok.(*etree.Element); ok && nsLocal(c, ns, local) {
			out = append(out, c)
		}
	}
	return out
}

// requireSingle returns the unique child element {ns}local. A schema cardinality of exactly
// one is a parse invariant: zero is a missing-element error, and more than one is rejected as
// a signature-wrapping vector (a verifier would digest the first while another consumer might
// read the second) — xmldsig-core1 §4.2, docs/specs/security.md §1.
func requireSingle(parent *etree.Element, ns, local string) (*etree.Element, error) {
	var found *etree.Element
	count := 0
	if parent != nil {
		for _, tok := range parent.Child {
			if c, ok := tok.(*etree.Element); ok && nsLocal(c, ns, local) {
				found = c
				count++
			}
		}
	}
	switch count {
	case 1:
		return found, nil
	case 0:
		return nil, fmt.Errorf("xmldsig: missing %s element", local)
	default:
		return nil, fmt.Errorf("xmldsig: %d %s elements, want exactly one (signature-wrapping risk)", count, local)
	}
}

// decodeBase64 decodes the base64 text of an element, ignoring XML whitespace. When s contains
// only base64 characters and CR/LF line breaks (which base64.StdEncoding skips natively), it
// decodes directly without intermediate string allocations.
func decodeBase64(s string) ([]byte, error) {
	hasOtherWS := false
	hasNonASCII := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			hasNonASCII = true
			break
		}
		if c <= ' ' && c != '\n' && c != '\r' {
			hasOtherWS = true
		}
	}
	if !hasNonASCII && !hasOtherWS {
		return base64.StdEncoding.DecodeString(s)
	}
	if hasNonASCII {
		return base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
	}
	clean := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] > ' ' {
			clean = append(clean, s[i])
		}
	}
	dst := make([]byte, base64.StdEncoding.DecodedLen(len(clean)))
	n, err := base64.StdEncoding.Decode(dst, clean)
	if err != nil {
		return nil, err
	}
	return dst[:n], nil
}

// simpleElementText returns the concatenated character-data text of a simpleType XML element,
// skipping XML comments (*etree.Comment) while rejecting nil elements or any child element,
// processing instruction, or markup directive. Unlike etree's el.Text(), which stops at the first
// non-CharData token and silently truncates trailing text, simpleElementText fails closed on
// unexpected markup tokens and concatenates split CharData around comments.
func simpleElementText(el *etree.Element) (string, error) {
	if el == nil {
		return "", errors.New("xmldsig: nil element")
	}
	if len(el.Child) == 0 {
		return "", nil
	}
	if len(el.Child) == 1 {
		switch t := el.Child[0].(type) {
		case *etree.CharData:
			return t.Data, nil
		case *etree.Comment:
			return "", nil
		default:
			return "", fmt.Errorf("xmldsig: unexpected child token in %s", el.Tag)
		}
	}
	var sb strings.Builder
	for _, tok := range el.Child {
		switch t := tok.(type) {
		case *etree.CharData:
			sb.WriteString(t.Data)
		case *etree.Comment:
		default:
			return "", fmt.Errorf("xmldsig: unexpected child token in %s", el.Tag)
		}
	}
	return sb.String(), nil
}

// decodeBase64Element reads a base64Binary simpleType element via simpleElementText and decodes its
// base64 payload.
func decodeBase64Element(el *etree.Element) ([]byte, error) {
	s, err := simpleElementText(el)
	if err != nil {
		return nil, err
	}
	return decodeBase64(s)
}

// parseInclusiveNamespaces returns the exclusive-c14n InclusiveNamespaces PrefixList declared
// under parent (a CanonicalizationMethod or exclusive-c14n Transform), or nil.
func parseInclusiveNamespaces(parent *etree.Element) []string {
	in := childElem(parent, namespaceExcC14N, elemInclusiveNamespaces)
	if in == nil {
		return nil
	}
	return strings.Fields(unprefixedAttr(in, attrPrefixList))
}

// ParseSignature parses a ds:Signature element into a typed Signature. The element's prefix is
// irrelevant; membership in the ds namespace is checked by resolved URI.
func ParseSignature(el *Element) (*Signature, error) {
	return parseSignature(etreeEl(el))
}

func parseSignature(el *etree.Element) (*Signature, error) {
	if !nsLocal(el, NamespaceDS, elemSignature) {
		return nil, fmt.Errorf("xmldsig: element is not a %s Signature", NamespaceDS)
	}
	sig := &Signature{el: el, Id: unprefixedAttr(el, attrID)}

	siEl, err := requireSingle(el, NamespaceDS, elemSignedInfo)
	if err != nil {
		return nil, err
	}
	si, err := parseSignedInfo(siEl)
	if err != nil {
		return nil, err
	}
	sig.SignedInfo = si

	svEl, err := requireSingle(el, NamespaceDS, elemSignatureValue)
	if err != nil {
		return nil, err
	}
	sv, err := decodeBase64Element(svEl)
	if err != nil {
		return nil, fmt.Errorf("xmldsig: SignatureValue is not valid base64: %w", err)
	}
	sig.SignatureValue = sv
	sig.sigValueEl = svEl
	sig.SigValueId = unprefixedAttr(svEl, attrID)

	if kis := childElems(el, NamespaceDS, elemKeyInfo); len(kis) > 1 {
		return nil, fmt.Errorf("xmldsig: %d KeyInfo elements, want at most one", len(kis))
	} else if len(kis) == 1 {
		ki, err := parseKeyInfo(kis[0])
		if err != nil {
			return nil, err
		}
		sig.KeyInfo = ki
	}

	for _, oEl := range childElems(el, NamespaceDS, elemObject) {
		obj, err := parseObject(oEl)
		if err != nil {
			return nil, err
		}
		sig.Objects = append(sig.Objects, obj)
	}
	return sig, nil
}

func parseObject(el *etree.Element) (*Object, error) {
	obj := &Object{
		el:       el,
		Id:       unprefixedAttr(el, attrID),
		MimeType: unprefixedAttr(el, attrMimeType),
		Encoding: unprefixedAttr(el, attrEncoding),
	}
	for _, mEl := range childElems(el, NamespaceDS, elemManifest) {
		m := &Manifest{el: mEl, Id: unprefixedAttr(mEl, attrID)}
		for _, r := range childElems(mEl, NamespaceDS, elemReference) {
			ref, err := parseReference(r)
			if err != nil {
				return nil, err
			}
			m.References = append(m.References, ref)
		}
		obj.Manifests = append(obj.Manifests, m)
	}
	for _, spEl := range childElems(el, NamespaceDS, elemSignatureProperties) {
		sp := &SignatureProperties{el: spEl, Id: unprefixedAttr(spEl, attrID)}
		for _, pEl := range childElems(spEl, NamespaceDS, elemSignatureProperty) {
			sp.Properties = append(sp.Properties, &SignatureProperty{
				el:     pEl,
				Target: unprefixedAttr(pEl, attrTarget),
				Id:     unprefixedAttr(pEl, attrID),
			})
		}
		obj.SignatureProperties = append(obj.SignatureProperties, sp)
	}
	return obj, nil
}

func parseSignedInfo(el *etree.Element) (*SignedInfo, error) {
	si := &SignedInfo{el: el, Id: unprefixedAttr(el, attrID)}

	cm, err := requireSingle(el, NamespaceDS, elemCanonicalizationMethod)
	if err != nil {
		return nil, err
	}
	si.CanonicalizationMethod = AlgorithmID(unprefixedAttr(cm, attrAlgorithm))
	si.C14NInclusivePrefixes = parseInclusiveNamespaces(cm)

	sm, err := requireSingle(el, NamespaceDS, elemSignatureMethod)
	if err != nil {
		return nil, err
	}
	si.SignatureMethod = AlgorithmID(unprefixedAttr(sm, attrAlgorithm))

	refEls := childElems(el, NamespaceDS, elemReference)
	if len(refEls) == 0 {
		return nil, fmt.Errorf("xmldsig: SignedInfo has no Reference")
	}
	for _, r := range refEls {
		ref, err := parseReference(r)
		if err != nil {
			return nil, err
		}
		si.References = append(si.References, ref)
	}
	return si, nil
}

// parseTransformsElement parses the ds:Transform children of a ds:Transforms element.
func parseTransformsElement(tsEl *etree.Element) []Transform {
	var ts []Transform
	for _, t := range childElems(tsEl, NamespaceDS, elemTransform) {
		ts = append(ts, Transform{
			el:                t,
			Algorithm:         AlgorithmID(unprefixedAttr(t, attrAlgorithm)),
			InclusivePrefixes: parseInclusiveNamespaces(t),
		})
	}
	return ts
}

func parseReference(el *etree.Element) (*Reference, error) {
	ref := &Reference{
		el:   el,
		Id:   unprefixedAttr(el, attrID),
		Type: unprefixedAttr(el, attrType),
	}
	if uri, ok := lookupUnprefixedAttr(el, attrURI); ok {
		ref.URI = uri
		ref.HasURI = true
	}

	tsEls := childElems(el, NamespaceDS, elemTransforms)
	switch len(tsEls) {
	case 0:
	case 1:
		ref.Transforms = parseTransformsElement(tsEls[0])
	default:
		return nil, fmt.Errorf("xmldsig: %d Transforms elements in Reference, want at most one", len(tsEls))
	}

	dm, err := requireSingle(el, NamespaceDS, elemDigestMethod)
	if err != nil {
		return nil, err
	}
	ref.DigestMethod = AlgorithmID(unprefixedAttr(dm, attrAlgorithm))

	dv, err := requireSingle(el, NamespaceDS, elemDigestValue)
	if err != nil {
		return nil, err
	}
	val, err := decodeBase64Element(dv)
	if err != nil {
		return nil, fmt.Errorf("xmldsig: DigestValue is not valid base64: %w", err)
	}
	ref.DigestValue = val
	return ref, nil
}
