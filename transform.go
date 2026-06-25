package xmldsig

import (
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"strings"

	"github.com/beevik/etree"

	"github.com/greatliontech/xmldsig/internal/xmltree"
)

// ErrUnsupportedTransform is returned for a transform this library does not run: general XPath
// filtering (only the bounded not(ancestor-or-self::ds:Signature) idiom is supported, see
// transformXPath), XPath Filter 2.0, and XSLT (refused — arbitrary computation in a signed
// document, xmldsig-core1 §6.6.5).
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
	case t.Algorithm == AlgXPath:
		return transformXPath(in, t)
	case t.Algorithm == AlgXPathFilter2:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedTransform, t.Algorithm)
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedTransform, t.Algorithm)
	}
}

// transformEnveloped removes the ds:Signature containing this transform from the node-set
// (xmldsig-core1 §6.6).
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

// xpathSignatureExclusion matches the one XPath expression this library runs: the enveloped-
// equivalent "exclude every ds:Signature subtree" idiom emitted by the Spanish @firma / AutoFirma
// stack (and the only XPath form seen in that ecosystem). The capture is the namespace prefix, which
// MUST resolve — in the ds:XPath element's namespace context — to the XML-DSig namespace; a prefix
// bound elsewhere denotes a different element and fails closed.
var xpathSignatureExclusion = regexp.MustCompile(`^not\(\s*ancestor-or-self::\s*([A-Za-z_][\w.\-]*):Signature\s*\)$`)

// transformXPath runs an XPath-filter transform (xmldsig-core1 §6.6.3). This library has no general
// XPath engine, so it runs ONLY the bounded not(ancestor-or-self::ds:Signature) idiom — the
// enveloped-equivalent node-set membership predicate "drop every node within a ds:Signature subtree",
// which the Spanish e-government signing stack (AutoFirma) emits on the document reference. Any other
// XPath expression is refused (fail closed). The transform is opt-in: AlgXPath is absent from
// DefaultPolicy.Transform, so reaching here means the caller's policy explicitly allowed it.
//
// The transform accepts octet input (re-parsing it per xmldsig-core1 §4.4.3.2): the AutoFirma
// document reference is the chain [enveloped-signature, c14n, xpath], where the c14n transform yields
// octets that this node-set transform must parse back. (The trifásico [c14n, enveloped, xpath] shape
// is NOT supported: the enveloped-signature transform there runs on octets and needs here() resolved
// against the original signature, which a detached re-parsed node-set cannot provide — it fails
// closed at the enveloped step.)
func transformXPath(in *dataObject, t Transform) (*dataObject, error) {
	if !isSignatureExclusionXPath(t.El) {
		return nil, fmt.Errorf("%w: %s (only not(ancestor-or-self::ds:Signature) is supported)", ErrUnsupportedTransform, AlgXPath)
	}
	ns := in.nodes
	if in.isOctets {
		// §4.4.3.2: a node-set transform fed octets (here, a preceding canonicalization transform)
		// MUST parse them via well-formed XML processing. xmltree.Parse rejects DTDs and bounds
		// traversal, so this adds no entity/DoS surface. The result retains comments (withComments
		// true): §6.6.3 yields a node-set "suitable for Canonical XML with Comments", deferring the
		// keep/drop decision to the subsequent canonicalization (the final implicit Canonical XML 1.0
		// here drops them anyway, so the common [enveloped, c14n, xpath] chain is unaffected).
		doc, err := xmltree.Parse(in.octets)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: XPath transform re-parsing octets: %w", err)
		}
		ns = &nodeSet{doc: doc, withComments: true}
	}
	root := ns.apex
	if root == nil {
		root = ns.doc.Root()
	}
	out := ns
	for _, sig := range FindSignatures(root) {
		out = out.withExcluded(sig) // the idiom's membership predicate: every ds:Signature subtree
	}
	return nodeData(out), nil
}

// isSignatureExclusionXPath reports whether transformEl is an XPath transform carrying exactly the
// not(ancestor-or-self::PREFIX:Signature) idiom with PREFIX bound to the XML-DSig namespace.
func isSignatureExclusionXPath(transformEl *etree.Element) bool {
	if transformEl == nil {
		return false
	}
	xp := childElem(transformEl, NamespaceDS, "XPath")
	if xp == nil {
		return false
	}
	m := xpathSignatureExclusion.FindStringSubmatch(strings.TrimSpace(xp.Text()))
	if m == nil {
		return false
	}
	ns, ok := resolveNamespacePrefix(xp, m[1])
	return ok && ns == NamespaceDS
}

// resolveNamespacePrefix resolves an XML namespace prefix to its URI within el's in-scope
// declarations (el and its ancestors) — the namespace context a signed XPath expression is read
// under. The reserved xml prefix is always the XML namespace.
func resolveNamespacePrefix(el *etree.Element, prefix string) (string, bool) {
	if prefix == "xml" {
		return "http://www.w3.org/XML/1998/namespace", true
	}
	for e := el; e != nil; e = e.Parent() {
		for _, a := range e.Attr {
			if a.Space == "xmlns" && a.Key == prefix {
				return a.Value, true
			}
		}
	}
	return "", false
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

// transformBase64 decodes the base64 content of the data object (xmldsig-core1 §6.6).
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
