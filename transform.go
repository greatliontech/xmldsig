package xmldsig

import (
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"strings"

	"github.com/beevik/etree"
)

// ErrUnsupportedTransform is returned for a transform this library does not run: XPath and
// XPath Filter 2.0 (deferred to chunk 18) and XSLT (refused — arbitrary computation in a
// signed document, docs/spec/core-signature.md §5.1).
var ErrUnsupportedTransform = errors.New("xmldsig: unsupported transform")

// dataObject is the value flowing through a Reference's transform chain: either an XML
// node-set or an octet stream. The kind is stored explicitly (isOctets) rather than derived
// from a nil check, so an empty octet stream is not mistaken for a node-set and a "neither"
// state is unrepresentable — construct only via octetData / nodeData.
type dataObject struct {
	isOctets bool
	nodes    *nodeSet
	octets   []byte
}

func octetData(b []byte) *dataObject   { return &dataObject{isOctets: true, octets: b} }
func nodeData(ns *nodeSet) *dataObject { return &dataObject{nodes: ns} }

// nodeSet is a same-document XML node-set: the whole document (apex nil) or a single element
// subtree (apex set), minus any excluded subtrees, with comment membership.
type nodeSet struct {
	doc          *etree.Document
	apex         *etree.Element // nil => the whole document
	excluded     map[*etree.Element]bool
	withComments bool
}

// withExcluded returns a copy of the node-set with el's subtree additionally excluded.
func (ns *nodeSet) withExcluded(el *etree.Element) *nodeSet {
	cp := *ns
	cp.excluded = maps.Clone(ns.excluded)
	if cp.excluded == nil {
		cp.excluded = map[*etree.Element]bool{}
	}
	cp.excluded[el] = true
	return &cp
}

// stringValue is the XPath string-value of the node-set: the concatenation, in document
// order, of all text in the set (excluded subtrees skipped).
func (ns *nodeSet) stringValue() string {
	var sb strings.Builder
	var walk func(el *etree.Element)
	walk = func(el *etree.Element) {
		if ns.excluded[el] {
			return
		}
		for _, child := range el.Child {
			switch c := child.(type) {
			case *etree.CharData:
				sb.WriteString(c.Data)
			case *etree.Element:
				walk(c)
			}
		}
	}
	if ns.apex != nil {
		walk(ns.apex)
	} else if root := ns.doc.Root(); root != nil {
		walk(root)
	}
	return sb.String()
}

// applyTransform runs a single transform on a data object, producing the next data object.
func applyTransform(in *dataObject, t Transform) (*dataObject, error) {
	switch {
	case isCanonicalizationAlgorithm(t.Algorithm):
		return transformCanonicalize(in, t.Algorithm, t.InclusivePrefixes)
	case t.Algorithm == AlgEnvelopedSignature:
		return transformEnveloped(in, t.El)
	case t.Algorithm == AlgBase64:
		return transformBase64(in)
	case t.Algorithm == AlgXSLT:
		return nil, fmt.Errorf("%w: XSLT is refused (arbitrary computation in a signed document)", ErrUnsupportedTransform)
	case t.Algorithm == AlgXPath, t.Algorithm == AlgXPathFilter2:
		return nil, fmt.Errorf("%w: %s (chunk 18)", ErrUnsupportedTransform, t.Algorithm)
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedTransform, t.Algorithm)
	}
}

// transformEnveloped removes the ds:Signature containing this transform from the node-set
// (docs/spec/core-signature.md §5).
func transformEnveloped(in *dataObject, transformEl *etree.Element) (*dataObject, error) {
	if in.isOctets {
		return nil, errors.New("xmldsig: enveloped-signature transform requires a node-set, got octets")
	}
	sig := ancestorSignature(transformEl)
	if sig == nil {
		return nil, errors.New("xmldsig: enveloped-signature transform is not within a Signature")
	}
	return nodeData(in.nodes.withExcluded(sig)), nil
}

// transformCanonicalize canonicalizes a node-set into octets.
func transformCanonicalize(in *dataObject, method AlgorithmID, prefixes []string) (*dataObject, error) {
	if in.isOctets {
		// A c14n transform on octets would have to re-parse them into a node-set; this
		// library does not support that pipeline shape.
		return nil, errors.New("xmldsig: canonicalization transform on an octet stream is not supported")
	}
	octets, err := canonicalizeNodeSet(in.nodes, method, prefixes)
	if err != nil {
		return nil, err
	}
	return octetData(octets), nil
}

// transformBase64 decodes the base64 content of the data object (docs/spec/core-signature.md §5).
func transformBase64(in *dataObject) (*dataObject, error) {
	var s string
	if in.isOctets {
		s = string(in.octets)
	} else {
		s = in.nodes.stringValue()
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		return nil, fmt.Errorf("xmldsig: base64 transform: %w", err)
	}
	return octetData(decoded), nil
}

// ancestorSignature returns the nearest ds:Signature ancestor of el (el included), or nil.
func ancestorSignature(el *etree.Element) *etree.Element {
	for e := el; e != nil; e = e.Parent() {
		if nsLocal(e, NamespaceDS, elemSignature) {
			return e
		}
	}
	return nil
}

// isCanonicalizationAlgorithm reports whether id is one of the six canonicalization methods.
func isCanonicalizationAlgorithm(id AlgorithmID) bool {
	_, ok := canonicalizationOptions(id, nil)
	return ok
}
