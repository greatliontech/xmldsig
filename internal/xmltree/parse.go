package xmltree

import (
	"errors"
	"fmt"

	"github.com/beevik/etree"
)

// ErrDirectiveNotAllowed is returned by Parse for a document containing a markup declaration
// (a DOCTYPE or other <!…> that is not a comment or CDATA) when DTDs are not permitted. DTDs
// are rejected by default as an XXE and entity-expansion attack surface (docs/spec/security.md
// §5); they are also omitted by canonicalization and do not appear in conformant XML-DSig/
// XAdES documents. Pass AllowDTD to opt into accepting them.
var ErrDirectiveNotAllowed = errors.New("xmltree: XML DOCTYPE/markup declaration is not permitted")

// ErrTraversalLimit is returned by Parse for a document whose element tree exceeds the configured
// depth or node-count limit (docs/spec/security.md §5) — a pathological deeply-nested or huge
// document that could otherwise drive the library's recursive tree walks into stack exhaustion.
var ErrTraversalLimit = errors.New("xmltree: document exceeds traversal limits")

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

// WithLimits bounds the parsed document's element tree (docs/spec/security.md §5): at most maxDepth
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
// off by default (DTDs are rejected). When enabled, the source is handed to the parser
// unmodified, so the XML §3.3.3 attribute-value normalization that Parse otherwise applies is
// NOT performed for DTD-bearing documents (a documented limitation of the legacy opt-in path);
// such documents may also fail to parse if they reference DTD-defined entities, which etree
// does not expand.
func AllowDTD() Option { return func(c *parseConfig) { c.allowDTD = true } }

// Parse reads XML source into an etree.Document. By default it (a) applies the XML §3.3.3
// attribute-value normalization that encoding/xml omits (see normalizeAttributeWhitespace),
// so the resulting tree canonicalizes in conformance with the spec, and (b) rejects any
// document containing a DOCTYPE/markup declaration (ErrDirectiveNotAllowed) — pass AllowDTD to
// accept them. Callers that need canonical-correct trees (signing, verifying) must parse
// through this function rather than etree directly.
func Parse(data []byte, opts ...Option) (*etree.Document, error) {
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
	// Preserve duplicate attributes rather than silently collapsing them to the last value,
	// so a duplicate-Id (or any duplicate-attribute) wrapping attempt stays visible to ID
	// resolution and to canonicalization+digest, where it is caught (docs/spec/security.md §5).
	doc.ReadSettings.PreserveDuplicateAttrs = true
	if err := doc.ReadFromBytes(norm); err != nil {
		return nil, err
	}
	if err := checkTraversalLimits(doc, cfg.maxDepth, cfg.maxNodes); err != nil {
		return nil, err
	}
	return doc, nil
}

// checkTraversalLimits verifies the document's element tree stays within maxDepth nested elements
// and maxNodes total elements. It walks ITERATIVELY (an explicit stack), so the limit check itself
// cannot recurse into the stack exhaustion it guards against, and it stops as soon as a bound is
// exceeded (bounded work and memory even for an over-limit document).
func checkTraversalLimits(doc *etree.Document, maxDepth, maxNodes int) error {
	root := doc.Root()
	if root == nil {
		return nil
	}
	type frame struct {
		el    *etree.Element
		depth int
	}
	stack := []frame{{root, 1}}
	nodes := 1
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if f.depth > maxDepth {
			return fmt.Errorf("%w: element nesting depth exceeds %d", ErrTraversalLimit, maxDepth)
		}
		for _, c := range f.el.ChildElements() {
			nodes++
			if nodes > maxNodes {
				return fmt.Errorf("%w: element count exceeds %d", ErrTraversalLimit, maxNodes)
			}
			stack = append(stack, frame{c, f.depth + 1})
		}
	}
	return nil
}

// ParseString is Parse for a string.
func ParseString(s string, opts ...Option) (*etree.Document, error) {
	return Parse([]byte(s), opts...)
}
