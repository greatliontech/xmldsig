package xmldsig

import (
	"github.com/greatliontech/xmldsig/internal/xmltree"
)

// ErrDirectiveNotAllowed is returned by Parse for a document containing a DOCTYPE / markup
// declaration when DTDs are not permitted (the default). DTDs are an XXE / entity-expansion
// attack surface, are omitted by canonicalization, and do not appear in conformant XML-DSig /
// XAdES documents; pass AllowDTD to accept them.
var ErrDirectiveNotAllowed = xmltree.ErrDirectiveNotAllowed

// ErrTraversalLimit is returned by Parse for a document whose element tree exceeds the configured
// depth or node-count limit (a pathological deeply-nested or huge document). See WithLimits.
var ErrTraversalLimit = xmltree.ErrTraversalLimit

// ErrDuplicateAttribute is returned by Parse and verification entry points when an element
// carries duplicate namespace declarations or duplicate attributes under XML 1.0 §3.1 WFC:
// Unique Att Spec and XML Namespaces 1.0 §6.3 (INV-DUP-ATTR).
var ErrDuplicateAttribute = xmltree.ErrDuplicateAttribute

// parseConfig accumulates the ParseOption settings before they are translated into the
// internal xmltree parser options. It keeps the public ParseOption type free of any
// internal/xmltree type (it is not an alias for xmltree.Option).
type parseConfig struct {
	allowDTD bool
	maxDepth int // 0 ⇒ keep the parser default
	maxNodes int // 0 ⇒ keep the parser default
}

// ParseOption configures Parse.
type ParseOption func(*parseConfig)

// resolveParseConfig applies the options onto a zero parseConfig.
func resolveParseConfig(opts []ParseOption) parseConfig {
	var c parseConfig
	for _, o := range opts {
		o(&c)
	}
	return c
}

// xmltreeOptions translates the accumulated ParseOption settings into the internal parser's
// options, preserving the "non-positive value keeps the default" semantics of WithLimits.
func (c parseConfig) xmltreeOptions() []xmltree.Option {
	var opts []xmltree.Option
	if c.allowDTD {
		opts = append(opts, xmltree.AllowDTD())
	}
	if c.maxDepth > 0 || c.maxNodes > 0 {
		opts = append(opts, xmltree.WithLimits(c.maxDepth, c.maxNodes))
	}
	return opts
}

// AllowDTD opts into accepting documents that contain a DOCTYPE / markup declaration (off by
// default). DTD-bearing documents are parsed unmodified, so the §3.3.3 attribute-value
// normalization is not applied to them.
func AllowDTD() ParseOption { return func(c *parseConfig) { c.allowDTD = true } }

// WithLimits bounds the parsed document's element tree against resource exhaustion (deeply-nested
// or huge documents): at most maxDepth nested elements and maxNodes total elements; exceeding
// either returns ErrTraversalLimit. A non-positive value keeps that dimension's default (5000
// depth / 5,000,000 nodes). These default bounds are generous for real signed documents while
// keeping the library's recursive tree walks within safe stack depth.
func WithLimits(maxDepth, maxNodes int) ParseOption {
	return func(c *parseConfig) {
		if maxDepth > 0 {
			c.maxDepth = maxDepth
		}
		if maxNodes > 0 {
			c.maxNodes = maxNodes
		}
	}
}

// Parse reads XML into a Document with the corrections and well-formedness gates the W3C
// canonicalization input model requires:
//
//   - XML 1.0 §2.11 end-of-line normalization over the WHOLE document — including comments and
//     processing instructions, where encoding/xml does not normalize #xD/CRLF.
//   - XML 1.0 §3.3.3 attribute-value normalization (literal whitespace → a single space, while
//     character/entity references survive).
//   - XML 1.0 §3.1 WFC: Unique Att Spec and XML Namespaces 1.0 §6.3 enforcement
//     (ErrDuplicateAttribute; INV-DUP-ATTR).
//   - DTD rejection (see AllowDTD).
//
// Documents that will be signed or verified MUST be parsed with this function. A tree parsed
// with etree directly canonicalizes differently from conformant implementations and yields
// non-interoperable or failing signatures.
func Parse(data []byte, opts ...ParseOption) (*Document, error) {
	doc, err := xmltree.Parse(data, resolveParseConfig(opts).xmltreeOptions()...)
	if err != nil {
		return nil, err
	}
	return wrapDoc(doc), nil
}

// ParseString is Parse for a string.
func ParseString(s string, opts ...ParseOption) (*Document, error) {
	doc, err := xmltree.ParseString(s, resolveParseConfig(opts).xmltreeOptions()...)
	if err != nil {
		return nil, err
	}
	return wrapDoc(doc), nil
}
