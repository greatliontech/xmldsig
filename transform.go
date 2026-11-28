package xmldsig

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"strings"

	"github.com/beevik/etree"

	"github.com/greatliontech/xmldsig/internal/xmltree"
)

// ErrUnsupportedTransform is returned for a transform this library does not run: general XPath
// filtering (only the bounded not(ancestor-or-self::ds:Signature) and namespace-agnostic
// local-name()/namespace-uri() Signature exclusion idioms are supported, see transformXPath),
// general XPath Filter 2.0 (only the bounded subtract /descendant::ds:Signature idiom, see
// transformXPathFilter2), and XSLT (refused — arbitrary computation in a signed document,
// xmldsig-core1 §6.6.5).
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
		for p := ns.apex; p != nil; p = p.Parent() {
			if ns.excluded[p] {
				return ""
			}
		}
		walk(ns.apex)
	} else if ns.doc != nil {
		if root := ns.doc.Root(); root != nil {
			walk(root)
		}
	}
	return sb.String()
}

// applyTransform runs a single transform on a data object, producing the next data object.
func applyTransform(in *dataObject, t Transform) (*dataObject, error) {
	switch {
	case isCanonicalizationAlgorithm(t.Algorithm):
		return transformCanonicalize(in, t.Algorithm, t.InclusivePrefixes)
	case t.Algorithm == AlgEnvelopedSignature:
		return transformEnveloped(in, t.el)
	case t.Algorithm == AlgBase64:
		return transformBase64(in)
	case t.Algorithm == AlgXSLT:
		return nil, fmt.Errorf("%w: XSLT is refused (arbitrary computation in a signed document)", ErrUnsupportedTransform)
	case t.Algorithm == AlgXPath:
		return transformXPath(in, t)
	case t.Algorithm == AlgXPathFilter2:
		return transformXPathFilter2(in, t)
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

// xpathSignatureExclusion matches the prefixed "exclude every ds:Signature subtree" XPath idiom
// emitted by the Spanish @firma / AutoFirma stack. The capture is the namespace prefix, which MUST
// resolve — in the ds:XPath element's namespace context — to the XML-DSig namespace; a prefix bound
// elsewhere denotes a different element and fails closed.
var xpathSignatureExclusion = regexp.MustCompile(`^not\s*\(\s*ancestor-or-self::\s*([A-Za-z_][\w.\-]*):Signature\s*\)$`)

// xpathAgnosticOuter matches the outer shell of the namespace-agnostic Signature exclusion idiom:
// not(ancestor-or-self::*[PREDICATE]).
var xpathAgnosticOuter = regexp.MustCompile(`^not\s*\(\s*ancestor-or-self::\s*\*\s*\[\s*(.+?)\s*\]\s*\)$`)

// transformXPath runs an XPath-filter transform (xmldsig-core1 §6.6.3). This library has no general
// XPath engine, so it runs ONLY the bounded enveloped-equivalent node-set membership predicate
// "drop every node within a ds:Signature subtree" — either not(ancestor-or-self::ds:Signature) (the
// Spanish @firma / AutoFirma form) or its namespace-agnostic local-name()/namespace-uri() equivalent.
// Any other XPath expression is refused (fail closed). The transform is opt-in: AlgXPath is absent
// from DefaultPolicy.Transform, so reaching here means the caller's policy explicitly allowed it.
//
// The transform accepts octet input (re-parsing it per xmldsig-core1 §4.4.3.2): the AutoFirma
// document reference is the chain [enveloped-signature, c14n, xpath], where the c14n transform yields
// octets that this node-set transform must parse back. (The trifásico [c14n, enveloped, xpath] shape
// is NOT supported: the enveloped-signature transform there runs on octets and needs here() resolved
// against the original signature, which a detached re-parsed node-set cannot provide — it fails
// closed at the enveloped step.)
func transformXPath(in *dataObject, t Transform) (*dataObject, error) {
	if !isSignatureExclusionXPath(t.el) {
		return nil, fmt.Errorf("%w: %s (only not(ancestor-or-self::ds:Signature) is supported)", ErrUnsupportedTransform, AlgXPath)
	}
	return excludeAllSignatures(in)
}

// transformXPathFilter2 runs an XPath Filter 2.0 transform (XML-Signature XPath Filter 2.0, W3C REC
// §3.2; xmldsig-core1 §6.6). As with the plain XPath transform, there is no general engine: it runs
// ONLY the bounded enveloped idiom the EU DSS reference library emits for enveloped XAdES — a single
// <XPath Filter="subtract">/descendant::ds:Signature</XPath>, which subtracts every ds:Signature
// subtree from the input node-set (the spec implicitly expands a selected node to its whole subtree).
// That is the same membership the plain-XPath idiom denotes, so it shares excludeAllSignatures. Any
// other Filter 2.0 expression (other operators, multiple filters, a different target) fails closed,
// and the transform is opt-in (AlgXPathFilter2 is absent from DefaultPolicy.Transform).
func transformXPathFilter2(in *dataObject, t Transform) (*dataObject, error) {
	if !isSignatureSubtractFilter2(t.el) {
		return nil, fmt.Errorf(`%w: %s (only a single Filter="subtract" /descendant::ds:Signature is supported)`, ErrUnsupportedTransform, AlgXPathFilter2)
	}
	return excludeAllSignatures(in)
}

// excludeAllSignatures applies the enveloped-equivalent node-set membership both supported XPath
// idioms denote — "drop every ds:Signature subtree" — to a node-set, or to octets by re-parsing them
// first. The re-parse implements xmldsig-core1 §4.4.3.2 (a node-set transform fed octets, e.g. by a
// preceding canonicalization, MUST parse them via well-formed XML processing); xmltree.Parse rejects
// DTDs, duplicate attributes, and over-deep trees, so it adds no entity/DoS surface. The parsed
// node-set retains comments (§6.6.3 yields a node-set "suitable for Canonical XML with Comments");
// the keep/drop decision is deferred to the subsequent canonicalization.
func excludeAllSignatures(in *dataObject) (*dataObject, error) {
	ns := in.nodes
	if in.isOctets {
		doc, err := xmltree.Parse(in.octets)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: XPath transform re-parsing octets: %w", err)
		}
		ns = &nodeSet{doc: doc, withComments: true}
	}
	var root *etree.Element
	if ns.doc != nil && ns.doc.Root() != nil {
		root = ns.doc.Root()
	} else {
		root = ns.apex
	}
	out := ns
	for _, sig := range findSignatures(root) {
		out = out.withExcluded(sig) // the idiom's membership predicate: every ds:Signature subtree
	}
	return nodeData(out), nil
}

// filter2SignatureSubtract matches the XPath expression of the DSS enveloped Filter 2.0 idiom:
// /descendant::ds:Signature (or the // shorthand). The captured prefix must resolve to the XML-DSig
// namespace, exactly as for the plain-XPath idiom.
var filter2SignatureSubtract = regexp.MustCompile(`^(?:/descendant::|//)\s*([A-Za-z_][\w.\-]*):Signature$`)

func singleChildElement(parent *etree.Element) (*etree.Element, bool) {
	if parent == nil {
		return nil, false
	}
	var only *etree.Element
	for _, tok := range parent.Child {
		if c, ok := tok.(*etree.Element); ok {
			if only != nil {
				return nil, false
			}
			only = c
		}
	}
	return only, only != nil
}

// isSignatureSubtractFilter2 reports whether transformEl is an XPath Filter 2.0 transform carrying
// exactly the DSS enveloped idiom: a single <XPath Filter="subtract"> (in the filter2 namespace)
// selecting every ds:Signature subtree, with the expression's prefix bound to the XML-DSig namespace.
func isSignatureSubtractFilter2(transformEl *etree.Element) bool {
	xp, ok := singleChildElement(transformEl)
	if !ok { // the bounded idiom is a single subtract filter; a sequence fails closed
		return false
	}
	if xp.Tag != "XPath" || xp.NamespaceURI() != string(AlgXPathFilter2) {
		return false
	}
	rawText, err := simpleElementText(xp)
	if err != nil {
		return false // unexpected child element / PI / directive inside <XPath> fails closed
	}
	// §3.2: Filter is an UNPREFIXED attribute.
	if unprefixedAttr(xp, "Filter") != "subtract" {
		return false
	}
	m := filter2SignatureSubtract.FindStringSubmatch(strings.TrimSpace(rawText))
	if m == nil {
		return false
	}
	ns, ok := resolveNamespacePrefix(xp, m[1])
	return ok && ns == NamespaceDS
}

// isSignatureExclusionXPath reports whether transformEl is an XPath transform carrying a single
// <ds:XPath> child (containing character data with optional XML comments) whose expression is either
// not(ancestor-or-self::PREFIX:Signature) with PREFIX bound to NamespaceDS, or the namespace-agnostic
// not(ancestor-or-self::*[local-name()='Signature' and namespace-uri()='http://www.w3.org/2000/09/xmldsig#']).
func isSignatureExclusionXPath(transformEl *etree.Element) bool {
	xp, ok := singleChildElement(transformEl)
	if !ok || !nsLocal(xp, NamespaceDS, "XPath") {
		return false
	}
	rawText, err := simpleElementText(xp)
	if err != nil {
		return false
	}
	expr := strings.TrimSpace(rawText)
	if m := xpathSignatureExclusion.FindStringSubmatch(expr); m != nil {
		ns, ok := resolveNamespacePrefix(xp, m[1])
		return ok && ns == NamespaceDS
	}
	return isNamespaceAgnosticSignatureExclusion(expr)
}

var xpathFuncEqPattern = regexp.MustCompile(`^(local-name|namespace-uri)\s*\(\s*\.?\s*\)\s*=\s*(.+)$`)

func parseXPathStringLiteral(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 2 {
		return "", false
	}
	q := s[0]
	if (q != '\'' && q != '"') || s[len(s)-1] != q {
		return "", false
	}
	inner := s[1 : len(s)-1]
	if strings.IndexByte(inner, q) >= 0 {
		return "", false
	}
	return inner, true
}

func parseXPathNameOrNSCheck(clause string) (fn, val string, ok bool) {
	m := xpathFuncEqPattern.FindStringSubmatch(strings.TrimSpace(clause))
	if m == nil {
		return "", "", false
	}
	lit, ok := parseXPathStringLiteral(m[2])
	if !ok {
		return "", "", false
	}
	return m[1], lit, true
}

// isNamespaceAgnosticSignatureExclusion matches
// not(ancestor-or-self::*[local-name()='Signature' and namespace-uri()='http://www.w3.org/2000/09/xmldsig#'])
// (allowing single or double XPath string quotes, optional '.' argument, optional whitespace, and
// either conjunct order).
func isNamespaceAgnosticSignatureExclusion(expr string) bool {
	m := xpathAgnosticOuter.FindStringSubmatch(expr)
	if m == nil {
		return false
	}
	pred := m[1]
	// Split on the XPath boolean operator `and` surrounded by whitespace. Because neither
	// 'Signature' nor NamespaceDS contains " and ", a valid two-conjunct predicate has exactly one.
	idx := -1
	for i := 0; i+5 <= len(pred); i++ {
		if isASCIIWhitespace(pred[i]) && pred[i+1:i+4] == "and" && isASCIIWhitespace(pred[i+4]) {
			if idx >= 0 {
				return false
			}
			idx = i
		}
	}
	if idx < 0 {
		return false
	}
	fn1, v1, ok1 := parseXPathNameOrNSCheck(pred[:idx])
	fn2, v2, ok2 := parseXPathNameOrNSCheck(pred[idx+5:])
	if !ok1 || !ok2 || fn1 == fn2 {
		return false
	}
	if fn1 == "namespace-uri" {
		fn1, v1, fn2, v2 = fn2, v2, fn1, v1
	}
	return fn1 == "local-name" && v1 == elemSignature && fn2 == "namespace-uri" && v2 == NamespaceDS
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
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
	decoded, err := decodeBase64(s)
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

// hasOnlyCanonicalizationTransforms reports whether ref carries zero non-canonicalization
// transforms (i.e. either implicit C14N with zero transforms, or solely canonicalization
// transforms — rejecting AlgEnvelopedSignature, AlgXPath, AlgXPathFilter2, AlgBase64, etc.).
func hasOnlyCanonicalizationTransforms(ref *Reference) bool {
	if ref == nil {
		return false
	}
	for _, t := range ref.Transforms {
		if !isCanonicalizationAlgorithm(t.Algorithm) {
			return false
		}
	}
	return true
}
