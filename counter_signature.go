package xmldsig

import (
	"errors"
	"fmt"

	"github.com/beevik/etree"
)

// ErrCounterSignatureBinding is returned when a countersignature does not bind the signature it is
// claimed to countersign: none of its validated references is a CountersignedSignature reference
// resolving to that signature's ds:SignatureValue element.
var ErrCounterSignatureBinding = errors.New("xmldsig: countersignature does not bind the parent SignatureValue")

// CounterSignatureElements returns the nested ds:Signature elements carried in the
// xades:CounterSignature unsigned properties of sigEl (EN 319 132-1 §5.2.7.2), in document order.
// Each is an independent signature that countersigns sigEl's ds:SignatureValue. Returns nil when
// sigEl is not a XAdES signature or carries no countersignatures.
func CounterSignatureElements(sigEl *etree.Element) []*etree.Element {
	usp := xadesChild(xadesChild(findQualifyingProperties(sigEl), "UnsignedProperties"), "UnsignedSignatureProperties")
	if usp == nil {
		return nil
	}
	var out []*etree.Element
	for _, cs := range xadesChildren(usp, "CounterSignature") {
		if sig := childElem(cs, NamespaceDS, elemSignature); sig != nil {
			out = append(out, sig)
		}
	}
	return out
}

// CounterSign produces an enveloped countersignature of parentSigEl (EN 319 132-1 §5.2.7.2): it
// ensures the parent's ds:SignatureValue carries an Id, appends a new xades:CounterSignature unsigned
// qualifying property to the parent's UnsignedSignatureProperties, and signs into it a ds:Signature
// whose CountersignedSignature reference (Type "http://uri.etsi.org/01903#CountersignedSignature")
// digests the parent's canonicalized ds:SignatureValue. parentSigEl must be a XAdES signature (it must
// carry QualifyingProperties to hold the unsigned CounterSignature property). The countersignature is
// produced under this Signer's configuration (plain XML-DSig, or XAdES when Signer.XAdES is set).
// Returns the nested countersignature element.
func (s *Signer) CounterSign(doc *etree.Document, parentSigEl *etree.Element) (*etree.Element, error) {
	qp := findQualifyingProperties(parentSigEl)
	if qp == nil {
		return nil, errors.New("xmldsig: CounterSign requires a XAdES parent signature (no QualifyingProperties)")
	}
	sv, err := requireSingle(parentSigEl, NamespaceDS, elemSignatureValue)
	if err != nil {
		return nil, fmt.Errorf("xmldsig: countersigned signature: %w", err)
	}
	id := sv.SelectAttrValue(attrID, "")
	if id == "" {
		id = genID("countersigned")
		sv.CreateAttr(attrID, id)
	}
	c14n := s.Canonicalization
	if c14n == "" {
		c14n = AlgExcC14N
	}
	usp := ensureUnsignedSignatureProperties(qp)
	cs := usp.CreateElement("xades:CounterSignature")
	counter, err := s.Sign(doc, &Request{
		References: []RefSpec{{
			URI:        "#" + id,
			Type:       XAdESCounterSignatureType,
			Transforms: []TransformSpec{{Algorithm: c14n, InclusivePrefixes: s.InclusivePrefixes}},
		}},
		Parent: cs,
	})
	if err != nil {
		usp.RemoveChild(cs) // roll back the empty property
		return nil, err
	}
	return counter, nil
}

// CounterSignatureResult reports the verification of one countersignature.
type CounterSignatureResult struct {
	// Element is the nested ds:Signature element of the countersignature.
	Element *etree.Element
	// Result is the verified countersignature (its references, signing certificate, and chain); nil
	// when Err is non-nil.
	Result *Result
	// Err is the verification or binding error for this countersignature, or nil on success.
	Err error
}

// VerifyCounterSignature verifies counterSigEl as a signature and confirms it countersigns
// parentSigEl (EN 319 132-1 §5.2.7): the countersignature must verify cryptographically AND one of
// its validated references must be a CountersignedSignature reference (Type
// "http://uri.etsi.org/01903#CountersignedSignature") that resolves, by element identity, to
// parentSigEl's ds:SignatureValue element. The element-identity binding (INV-COUNTERSIG-BINDS-PARENT)
// is what blocks relocating a countersignature onto a signature it did not countersign — a reference
// merely typed as a countersignature, or one resolving to a different element, is rejected.
func (v *Verifier) VerifyCounterSignature(doc *etree.Document, parentSigEl, counterSigEl *etree.Element) (*Result, error) {
	// requireSingle rejects a malformed parent carrying zero or multiple ds:SignatureValue elements
	// (a signature-wrapping shape), so the binding compares against the one unambiguous SignatureValue.
	sv, err := requireSingle(parentSigEl, NamespaceDS, elemSignatureValue)
	if err != nil {
		return nil, fmt.Errorf("xmldsig: countersigned signature: %w", err)
	}
	res, err := v.Verify(doc, counterSigEl)
	if err != nil {
		return nil, err
	}
	for _, vr := range res.References {
		if vr.Element == sv && vr.Reference.Type == XAdESCounterSignatureType {
			return res, nil
		}
	}
	return nil, ErrCounterSignatureBinding
}

// VerifyCounterSignatures discovers every direct countersignature of parentSigEl (the
// xades:CounterSignature properties, §5.2.7.2) and verifies each against parentSigEl. It returns one
// result per countersignature, in document order, each carrying either a verified Result or an Err —
// a failing countersignature does not abort the others, and (because a countersignature is an
// unsigned property) does not affect the validity of parentSigEl itself.
func (v *Verifier) VerifyCounterSignatures(doc *etree.Document, parentSigEl *etree.Element) []*CounterSignatureResult {
	var out []*CounterSignatureResult
	for _, csEl := range CounterSignatureElements(parentSigEl) {
		res, err := v.VerifyCounterSignature(doc, parentSigEl, csEl)
		out = append(out, &CounterSignatureResult{Element: csEl, Result: res, Err: err})
	}
	return out
}
