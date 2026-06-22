package xmltree

import (
	"errors"

	"github.com/beevik/etree"
)

// ErrDirectiveNotAllowed is returned by Parse for a document containing a markup declaration
// (a DOCTYPE or other <!…> that is not a comment or CDATA) when DTDs are not permitted. DTDs
// are rejected by default as an XXE and entity-expansion attack surface (docs/spec/security.md
// §5); they are also omitted by canonicalization and do not appear in conformant XML-DSig/
// XAdES documents. Pass AllowDTD to opt into accepting them.
var ErrDirectiveNotAllowed = errors.New("xmltree: XML DOCTYPE/markup declaration is not permitted")

type parseConfig struct {
	allowDTD bool
}

// Option configures Parse.
type Option func(*parseConfig)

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
	var cfg parseConfig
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
	return doc, nil
}

// ParseString is Parse for a string.
func ParseString(s string, opts ...Option) (*etree.Document, error) {
	return Parse([]byte(s), opts...)
}
