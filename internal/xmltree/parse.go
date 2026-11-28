package xmltree

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"strings"
	"unicode/utf8"

	"github.com/beevik/etree"
)

// ErrDirectiveNotAllowed is returned by Parse for a document containing a markup declaration
// (a DOCTYPE or other <!…> that is not a comment or CDATA) when DTDs are not permitted. DTDs
// are rejected by default as an XXE and entity-expansion attack surface (docs/specs/security.md
// §5); they are also omitted by canonicalization and do not appear in conformant XML-DSig/
// XAdES documents. Pass AllowDTD to opt into accepting them.
var ErrDirectiveNotAllowed = errors.New("xmltree: XML DOCTYPE/markup declaration is not permitted")

// ErrTraversalLimit is returned by Parse for a document whose element tree exceeds the configured
// depth or node-count limit (docs/specs/security.md §5) — a pathological deeply-nested or huge
// document that could otherwise drive the library's recursive tree walks into stack exhaustion.
var ErrTraversalLimit = errors.New("xmltree: document exceeds traversal limits")

// ErrDuplicateAttribute is returned when an element carries duplicate namespace declarations or
// two attributes with the same QName or expanded {namespaceURI, localName} (XML 1.0 §3.1 WFC:
// Unique Att Spec; XML Namespaces 1.0 §6.3; INV-DUP-ATTR, docs/specs/security.md §5).
var ErrDuplicateAttribute = errors.New("xmltree: duplicate attribute on element")

const (
	xmlNamespaceURI   = "http://www.w3.org/XML/1998/namespace"
	xmlnsNamespaceURI = "http://www.w3.org/2000/xmlns/"
	utf8BOMStr        = "\xEF\xBB\xBF"
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

const (
	// DefaultMaxDepth / DefaultMaxNodes are the default element-tree bounds: generous for real
	// signed documents (which are shallow and modest), low enough that the recursive walks over the
	// parsed tree cannot exhaust the stack.
	DefaultMaxDepth = 5000
	DefaultMaxNodes = 5_000_000
)

type parseConfig struct {
	allowDTD bool
	maxDepth int
	maxNodes int
}

// Option configures Parse.
type Option func(*parseConfig)

// WithLimits bounds the parsed document's element tree (docs/specs/security.md §5): at most maxDepth
// nested elements and maxNodes total elements; exceeding either returns ErrTraversalLimit. A
// non-positive value for either dimension keeps its default (DefaultMaxDepth / DefaultMaxNodes).
func WithLimits(maxDepth, maxNodes int) Option {
	return func(c *parseConfig) {
		if maxDepth > 0 {
			c.maxDepth = maxDepth
		}
		if maxNodes > 0 {
			c.maxNodes = maxNodes
		}
	}
}

// AllowDTD opts into accepting documents that contain a DOCTYPE/markup declaration. This is
// off by default (DTDs are rejected as an XXE / entity-expansion surface). When enabled, the
// source is handed to the parser unmodified and the DTD itself is NOT processed (encoding/xml,
// hence etree, does not read DTD content). Consequences — all documented limitations of this
// legacy opt-in path, NOT applied because doing so would require a DTD processor, i.e. exactly
// the attack surface the default rejection exists to avoid:
//
//   - The XML §3.3.3 attribute-value normalization that Parse otherwise applies is not performed.
//   - DTD ATTLIST-declared DEFAULT attributes are not materialized onto elements, and attribute-
//     TYPE-aware normalization (the W3C Canonical XML 1.0 §3.3 default-attribute and §3.4
//     NMTOKENS/ID type-collapse behaviours) is not applied — attribute values keep the CDATA
//     rule. So such a document's canonical form can differ from a validating processor's view.
//   - A document that references DTD-defined entities may fail to parse (etree does not expand
//     them).
//
// Conformant XML-DSig / XAdES documents do not use DTDs, so these gaps are unreachable on the
// default secure path; the opt-in caller accepts them.
func AllowDTD() Option { return func(c *parseConfig) { c.allowDTD = true } }

// Parse reads UTF-8 XML source into an etree.Document. By default it (a) validates UTF-8 and
// rejects non-UTF-8 XML encoding declarations, (b) applies the XML §3.3.3 attribute-value
// normalization that encoding/xml omits (see normalizeAttributeWhitespace), so the resulting
// tree canonicalizes in conformance with the spec, (c) rejects any document containing a
// DOCTYPE/markup declaration (ErrDirectiveNotAllowed) — pass AllowDTD to accept them, and
// (d) enforces single-root document well-formedness, XML Namespaces 1.0 §2/§3/§6.3, XML 1.0
// §3.1 attribute uniqueness (ErrDuplicateAttribute), and element traversal bounds
// (ErrTraversalLimit). Callers that need canonical-correct trees (signing, verifying) must
// parse through this function rather than etree directly.
func Parse(data []byte, opts ...Option) (*etree.Document, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("xmltree: input is not valid UTF-8")
	}
	// XML 1.0 §4.3.3 permits a single leading UTF-8 byte order mark (#xFEFF) before the XML
	// declaration or document content; strip at most one while rejecting duplicate BOMs.
	if bytes.HasPrefix(data, utf8BOM) {
		data = data[len(utf8BOM):]
		if bytes.HasPrefix(data, utf8BOM) {
			return nil, errors.New("xmltree: duplicate UTF-8 BOM")
		}
	}
	cfg := parseConfig{maxDepth: DefaultMaxDepth, maxNodes: DefaultMaxNodes}
	for _, o := range opts {
		o(&cfg)
	}

	norm, hasDirective := normalizeAttributeWhitespace(data)
	if hasDirective {
		if !cfg.allowDTD {
			return nil, ErrDirectiveNotAllowed
		}
		// DTD permitted: parse the raw source (attribute-value normalization is not applied
		// to DTD documents — see AllowDTD).
		norm = data
	}

	doc := etree.NewDocument()
	// Preserve duplicate attributes in etree so CheckTraversalLimits can detect and reject them
	// explicitly with ErrDuplicateAttribute rather than silently collapsing to the last value
	// while other XML consumers read the first (INV-DUP-ATTR, docs/specs/security.md §5).
	doc.ReadSettings.PreserveDuplicateAttrs = true
	if err := doc.ReadFromBytes(norm); err != nil {
		return nil, err
	}
	if err := CheckTraversalLimits(doc, cfg.maxDepth, cfg.maxNodes); err != nil {
		return nil, err
	}
	return doc, nil
}

func isXMLWhitespaceOnly(s string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\n', '\r':
		default:
			return false
		}
	}
	return true
}

// validateXMLDeclInst validates the pseudo-attribute list of an <?xml ...?> declaration,
// accepting only UTF-8 ("UTF-8" or "utf-8") when an encoding pseudo-attribute is present.
func validateXMLDeclInst(inst string) error {
	s := strings.TrimSpace(inst)
	seenEncoding := false
	for len(s) > 0 {
		eq := strings.IndexByte(s, '=')
		if eq <= 0 {
			return errors.New("xmltree: malformed XML declaration")
		}
		name := strings.TrimRight(s[:eq], " \t\n\r")
		rest := strings.TrimLeft(s[eq+1:], " \t\n\r")
		if len(rest) < 2 || (rest[0] != '"' && rest[0] != '\'') {
			return errors.New("xmltree: malformed XML declaration attribute quote")
		}
		q := rest[0]
		end := strings.IndexByte(rest[1:], q)
		if end < 0 {
			return errors.New("xmltree: unterminated XML declaration attribute")
		}
		val := rest[1 : 1+end]
		s = strings.TrimLeft(rest[2+end:], " \t\n\r")
		switch name {
		case "encoding":
			if seenEncoding {
				return errors.New("xmltree: duplicate encoding in XML declaration")
			}
			seenEncoding = true
			if !strings.EqualFold(val, "UTF-8") {
				return fmt.Errorf("xmltree: unsupported XML encoding %q (only UTF-8 is accepted)", val)
			}
		case "version", "standalone":
		default:
			return fmt.Errorf("xmltree: unknown XML declaration attribute %q", name)
		}
	}
	return nil
}

// validateNamespaceDecl enforces XML Namespaces 1.0 §2/§3 on a single xmlns or xmlns:prefix
// declaration on element <tag>.
func validateNamespaceDecl(prefix, value, tag string) error {
	if prefix == "xmlns" || value == xmlnsNamespaceURI {
		return fmt.Errorf("xmltree: reserved xmlns namespace declaration on <%s>", tag)
	}
	if prefix == "xml" && value != xmlNamespaceURI {
		return fmt.Errorf("xmltree: reserved xml prefix bound to %q on <%s>", value, tag)
	}
	if prefix != "xml" && value == xmlNamespaceURI {
		return fmt.Errorf("xmltree: reserved XML namespace bound to non-xml prefix %q on <%s>", prefix, tag)
	}
	if prefix != "" && value == "" {
		return fmt.Errorf("xmltree: empty namespace undeclaration xmlns:%s=\"\" on <%s> (illegal in XML Namespaces 1.0)", prefix, tag)
	}
	return nil
}

// CheckTraversalLimits verifies document-level XML 1.0 well-formedness (exact single root
// element, whitespace-only top-level character data, valid UTF-8, UTF-8-only XML declaration),
// element nesting/count bounds (maxDepth, maxNodes), XML Namespaces 1.0 §2/§3 reserved-prefix
// and non-empty prefixed-binding rules, and XML 1.0 §3.1 / XML Namespaces 1.0 §6.3 attribute
// uniqueness (INV-DUP-ATTR). It walks ITERATIVELY (an explicit stack), so the check itself
// cannot recurse into the stack exhaustion it guards against.
func CheckTraversalLimits(doc *etree.Document, maxDepth, maxNodes int) error {
	if doc == nil {
		return errors.New("xmltree: nil document")
	}
	var root *etree.Element
	rootCount := 0
	seenXMLDecl := false
	seenNonDeclToken := false
	for i, tok := range doc.Child {
		switch t := tok.(type) {
		case *etree.Element:
			root = t
			rootCount++
			seenNonDeclToken = true
		case *etree.CharData:
			if !utf8.ValidString(t.Data) {
				return errors.New("xmltree: invalid UTF-8 in top-level character data")
			}
			s := t.Data
			if i == 0 && strings.HasPrefix(s, utf8BOMStr) {
				s = s[len(utf8BOMStr):]
			}
			if !isXMLWhitespaceOnly(s) {
				return errors.New("xmltree: non-whitespace character data outside root element")
			}
			if s != "" {
				seenNonDeclToken = true
			}
		case *etree.Comment:
			if !utf8.ValidString(t.Data) {
				return errors.New("xmltree: invalid UTF-8 in comment")
			}
			seenNonDeclToken = true
		case *etree.ProcInst:
			if !utf8.ValidString(t.Target) || !utf8.ValidString(t.Inst) {
				return errors.New("xmltree: invalid UTF-8 in processing instruction")
			}
			if strings.EqualFold(t.Target, "xml") {
				if t.Target != "xml" || seenXMLDecl || seenNonDeclToken || rootCount > 0 {
					return errors.New("xmltree: misplaced or reserved xml processing instruction")
				}
				seenXMLDecl = true
				if err := validateXMLDeclInst(t.Inst); err != nil {
					return err
				}
			} else {
				seenNonDeclToken = true
			}
		}
	}
	if rootCount == 0 {
		return errors.New("xmltree: document has no root element")
	}
	if rootCount > 1 {
		return fmt.Errorf("xmltree: document has %d root elements, want exactly 1", rootCount)
	}

	type frame struct {
		el    *etree.Element
		depth int
		ns    map[string]string // prefix -> namespace URI for prefixed attributes
	}
	var stackBuf [64]frame
	stack := append(stackBuf[:0], frame{root, 1, nil})
	nodes := 1
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if f.depth > maxDepth {
			return fmt.Errorf("%w: element nesting depth exceeds %d", ErrTraversalLimit, maxDepth)
		}
		if !utf8.ValidString(f.el.Space) || !utf8.ValidString(f.el.Tag) {
			return errors.New("xmltree: invalid UTF-8 in element name")
		}
		if f.el.Space == "xmlns" || (f.el.Space == "" && f.el.Tag == "xmlns") {
			return errors.New("xmltree: element uses reserved xmlns name")
		}
		hasChildEl := false
		for _, tok := range f.el.Child {
			switch t := tok.(type) {
			case *etree.Element:
				hasChildEl = true
			case *etree.CharData:
				if !utf8.ValidString(t.Data) {
					return errors.New("xmltree: invalid UTF-8 in character data")
				}
			case *etree.Comment:
				if !utf8.ValidString(t.Data) {
					return errors.New("xmltree: invalid UTF-8 in comment")
				}
			case *etree.ProcInst:
				if !utf8.ValidString(t.Target) || !utf8.ValidString(t.Inst) {
					return errors.New("xmltree: invalid UTF-8 in processing instruction")
				}
				if strings.EqualFold(t.Target, "xml") {
					return errors.New("xmltree: reserved xml processing instruction inside element")
				}
			}
		}
		childNS, err := checkElementAttributes(f.el, f.ns, hasChildEl)
		if err != nil {
			return err
		}
		for _, tok := range f.el.Child {
			c, ok := tok.(*etree.Element)
			if !ok {
				continue
			}
			nodes++
			if nodes > maxNodes {
				return fmt.Errorf("%w: element count exceeds %d", ErrTraversalLimit, maxNodes)
			}
			stack = append(stack, frame{c, f.depth + 1, childNS})
		}
	}
	return nil
}

// isNSDecl reports whether a is an xmlns or xmlns:prefix declaration, returning its declared
// prefix ("" for default xmlns) and true when so.
func isNSDecl(a etree.Attr) (string, bool) {
	if a.Space == "xmlns" {
		return a.Key, true
	}
	if a.Space == "" && a.Key == "xmlns" {
		return "", true
	}
	return "", false
}

// resolveAttrPrefix resolves a non-empty attribute prefix on el using el's own xmlns:prefix
// declarations first, then parentNS, with "xml" always bound to xmlNamespaceURI.
func resolveAttrPrefix(prefix string, el *etree.Element, parentNS map[string]string) string {
	if prefix == "xml" {
		return xmlNamespaceURI
	}
	for _, a := range el.Attr {
		if a.Space == "xmlns" && a.Key == prefix {
			return a.Value
		}
	}
	return parentNS[prefix]
}

// checkElementAttributes enforces XML Namespaces 1.0 §2/§3/§6.3 and XML 1.0 §3.1 WFC: Unique
// Att Spec on el, and returns the prefix->URI map to propagate to el's child elements
// (copy-on-write, allocated only when el declares xmlns:prefix bindings and actually has child
// elements).
func checkElementAttributes(el *etree.Element, parentNS map[string]string, hasChildEl bool) (map[string]string, error) {
	attrs := el.Attr
	n := len(attrs)
	if n == 0 {
		return parentNS, nil
	}
	if n <= 8 {
		hasPrefixDecl := false
		for i := 0; i < n; i++ {
			ai := attrs[i]
			if !utf8.ValidString(ai.Space) || !utf8.ValidString(ai.Key) || !utf8.ValidString(ai.Value) {
				return nil, fmt.Errorf("xmltree: invalid UTF-8 in attribute on <%s>", el.Tag)
			}
			if pi, ok := isNSDecl(ai); ok {
				if err := validateNamespaceDecl(pi, ai.Value, el.Tag); err != nil {
					return nil, err
				}
				if pi != "" && pi != "xml" {
					hasPrefixDecl = true
				}
				for j := 0; j < i; j++ {
					if pj, okJ := isNSDecl(attrs[j]); okJ && pi == pj {
						return nil, fmt.Errorf("%w: duplicate namespace declaration on <%s>", ErrDuplicateAttribute, el.Tag)
					}
				}
				continue
			}
			for j := 0; j < i; j++ {
				aj := attrs[j]
				if _, okJ := isNSDecl(aj); okJ {
					continue
				}
				if ai.Space == aj.Space && ai.Key == aj.Key {
					return nil, fmt.Errorf("%w: attribute %q on <%s>", ErrDuplicateAttribute, ai.Key, el.Tag)
				}
				if ai.Key == aj.Key && ai.Space != "" && aj.Space != "" {
					uriI := resolveAttrPrefix(ai.Space, el, parentNS)
					if uriI != "" && uriI == resolveAttrPrefix(aj.Space, el, parentNS) {
						return nil, fmt.Errorf("%w: expanded attribute {%s}%s on <%s>", ErrDuplicateAttribute, uriI, ai.Key, el.Tag)
					}
				}
			}
		}
		if !hasChildEl || !hasPrefixDecl {
			return parentNS, nil
		}
		childNS := make(map[string]string, len(parentNS)+2)
		maps.Copy(childNS, parentNS)
		for _, a := range attrs {
			if a.Space == "xmlns" && a.Key != "xml" {
				childNS[a.Key] = a.Value
			}
		}
		return childNS, nil
	}

	// Large attribute list (> 8): linear-time checks with maps to prevent quadratic behavior.
	type attrKey struct{ a, b string }
	seenNS := make(map[string]bool, n)
	var localNS map[string]string
	for _, a := range attrs {
		if !utf8.ValidString(a.Space) || !utf8.ValidString(a.Key) || !utf8.ValidString(a.Value) {
			return nil, fmt.Errorf("xmltree: invalid UTF-8 in attribute on <%s>", el.Tag)
		}
		if p, ok := isNSDecl(a); ok {
			if err := validateNamespaceDecl(p, a.Value, el.Tag); err != nil {
				return nil, err
			}
			if seenNS[p] {
				return nil, fmt.Errorf("%w: duplicate namespace declaration on <%s>", ErrDuplicateAttribute, el.Tag)
			}
			seenNS[p] = true
			if p != "" && p != "xml" {
				if localNS == nil {
					localNS = make(map[string]string, 4)
				}
				localNS[p] = a.Value
			}
		}
	}
	resolve := func(prefix string) string {
		if prefix == "xml" {
			return xmlNamespaceURI
		}
		if v, ok := localNS[prefix]; ok {
			return v
		}
		return parentNS[prefix]
	}
	seenQName := make(map[attrKey]bool, n)
	seenExpanded := make(map[attrKey]bool, n)
	for _, a := range attrs {
		if _, ok := isNSDecl(a); ok {
			continue
		}
		qk := attrKey{a.Space, a.Key}
		if seenQName[qk] {
			return nil, fmt.Errorf("%w: attribute %q on <%s>", ErrDuplicateAttribute, a.Key, el.Tag)
		}
		seenQName[qk] = true
		if a.Space != "" {
			if uri := resolve(a.Space); uri != "" {
				ek := attrKey{uri, a.Key}
				if seenExpanded[ek] {
					return nil, fmt.Errorf("%w: expanded attribute {%s}%s on <%s>", ErrDuplicateAttribute, uri, a.Key, el.Tag)
				}
				seenExpanded[ek] = true
			}
		}
	}
	if !hasChildEl || len(localNS) == 0 {
		return parentNS, nil
	}
	childNS := make(map[string]string, len(parentNS)+len(localNS))
	maps.Copy(childNS, parentNS)
	maps.Copy(childNS, localNS)
	return childNS, nil
}

// ParseString is Parse for a string.
func ParseString(s string, opts ...Option) (*etree.Document, error) {
	return Parse([]byte(s), opts...)
}
