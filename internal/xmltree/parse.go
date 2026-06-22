package xmltree

import (
	"errors"

	"github.com/beevik/etree"
)

// ErrDirectiveNotAllowed is returned by Parse for a document containing a markup declaration
// (a DOCTYPE or other <!…> that is not a comment or CDATA). DTDs are rejected as an XXE and
// entity-expansion attack surface (docs/spec/security.md §5); they are also omitted by
// canonicalization and do not appear in conformant XML-DSig/XAdES documents.
var ErrDirectiveNotAllowed = errors.New("xmltree: XML DOCTYPE/markup declaration is not permitted")

// Parse reads XML source into an etree.Document, first applying the XML §3.3.3
// attribute-value normalization that encoding/xml omits (see normalizeAttributeWhitespace),
// so that the resulting tree canonicalizes in conformance with the spec. A document
// containing a DOCTYPE/markup declaration is rejected with ErrDirectiveNotAllowed. Callers
// that need canonical-correct trees (signing, verifying) must parse through this function
// rather than etree directly.
func Parse(data []byte) (*etree.Document, error) {
	norm, hasDirective := normalizeAttributeWhitespace(data)
	if hasDirective {
		return nil, ErrDirectiveNotAllowed
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(norm); err != nil {
		return nil, err
	}
	return doc, nil
}

// ParseString is Parse for a string.
func ParseString(s string) (*etree.Document, error) {
	return Parse([]byte(s))
}
