package xmldsig

import (
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/beevik/etree"
)

// nsLocal reports whether el is the element {ns}local, resolving el's prefix to its namespace
// URI (so any prefix — ds, dsig, or the default — is accepted).
func nsLocal(el *etree.Element, ns, local string) bool {
	return el.Tag == local && el.NamespaceURI() == ns
}

// childElem returns the first child element {ns}local, or nil.
func childElem(parent *etree.Element, ns, local string) *etree.Element {
	for _, c := range parent.ChildElements() {
		if nsLocal(c, ns, local) {
			return c
		}
	}
	return nil
}

// childElems returns all child elements {ns}local in document order.
func childElems(parent *etree.Element, ns, local string) []*etree.Element {
	var out []*etree.Element
	for _, c := range parent.ChildElements() {
		if nsLocal(c, ns, local) {
			out = append(out, c)
		}
	}
	return out
}

// requireSingle returns the unique child element {ns}local. A schema cardinality of exactly
// one is a parse invariant: zero is a missing-element error, and more than one is rejected as
// a signature-wrapping vector (a verifier would digest the first while another consumer might
// read the second) — xmldsig-core1 §4.2, security.md §1.
func requireSingle(parent *etree.Element, ns, local string) (*etree.Element, error) {
	els := childElems(parent, ns, local)
	switch len(els) {
	case 1:
		return els[0], nil
	case 0:
		return nil, fmt.Errorf("xmldsig: missing %s element", local)
	default:
		return nil, fmt.Errorf("xmldsig: %d %s elements, want exactly one (signature-wrapping risk)", len(els), local)
	}
}

// decodeBase64 decodes the base64 text of an element, ignoring the whitespace XML may insert.
func decodeBase64(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
}

// parseInclusiveNamespaces returns the exclusive-c14n InclusiveNamespaces PrefixList declared
// under parent (a CanonicalizationMethod or exclusive-c14n Transform), or nil.
func parseInclusiveNamespaces(parent *etree.Element) []string {
	in := childElem(parent, namespaceExcC14N, elemInclusiveNamespaces)
	if in == nil {
		return nil
	}
	return strings.Fields(in.SelectAttrValue(attrPrefixList, ""))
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
	sig := &Signature{el: el, Id: el.SelectAttrValue(attrID, "")}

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
	sv, err := decodeBase64(svEl.Text())
	if err != nil {
		return nil, fmt.Errorf("xmldsig: SignatureValue is not valid base64: %w", err)
	}
	sig.SignatureValue = sv
	sig.sigValueEl = svEl
	sig.SigValueId = svEl.SelectAttrValue(attrID, "")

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
		Id:       el.SelectAttrValue(attrID, ""),
		MimeType: el.SelectAttrValue(attrMimeType, ""),
		Encoding: el.SelectAttrValue(attrEncoding, ""),
	}
	for _, mEl := range childElems(el, NamespaceDS, elemManifest) {
		m := &Manifest{el: mEl, Id: mEl.SelectAttrValue(attrID, "")}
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
		sp := &SignatureProperties{el: spEl, Id: spEl.SelectAttrValue(attrID, "")}
		for _, pEl := range childElems(spEl, NamespaceDS, elemSignatureProperty) {
			sp.Properties = append(sp.Properties, &SignatureProperty{
				el:     pEl,
				Target: pEl.SelectAttrValue(attrTarget, ""),
				Id:     pEl.SelectAttrValue(attrID, ""),
			})
		}
		obj.SignatureProperties = append(obj.SignatureProperties, sp)
	}
	return obj, nil
}

func parseSignedInfo(el *etree.Element) (*SignedInfo, error) {
	si := &SignedInfo{el: el, Id: el.SelectAttrValue(attrID, "")}

	cm, err := requireSingle(el, NamespaceDS, elemCanonicalizationMethod)
	if err != nil {
		return nil, err
	}
	si.CanonicalizationMethod = AlgorithmID(cm.SelectAttrValue(attrAlgorithm, ""))
	si.C14NInclusivePrefixes = parseInclusiveNamespaces(cm)

	sm, err := requireSingle(el, NamespaceDS, elemSignatureMethod)
	if err != nil {
		return nil, err
	}
	si.SignatureMethod = AlgorithmID(sm.SelectAttrValue(attrAlgorithm, ""))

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
			Algorithm:         AlgorithmID(t.SelectAttrValue(attrAlgorithm, "")),
			InclusivePrefixes: parseInclusiveNamespaces(t),
		})
	}
	return ts
}

func parseReference(el *etree.Element) (*Reference, error) {
	ref := &Reference{
		el:   el,
		Id:   el.SelectAttrValue(attrID, ""),
		Type: el.SelectAttrValue(attrType, ""),
	}
	if a := el.SelectAttr(attrURI); a != nil {
		ref.URI = a.Value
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
	ref.DigestMethod = AlgorithmID(dm.SelectAttrValue(attrAlgorithm, ""))

	dv, err := requireSingle(el, NamespaceDS, elemDigestValue)
	if err != nil {
		return nil, err
	}
	val, err := decodeBase64(dv.Text())
	if err != nil {
		return nil, fmt.Errorf("xmldsig: DigestValue is not valid base64: %w", err)
	}
	ref.DigestValue = val
	return ref, nil
}
