package xmldsig

import (
	"github.com/beevik/etree"

	"github.com/greatliontech/xmldsig/internal/xmltree"
)

// ErrDirectiveNotAllowed is returned by Parse for a document containing a DOCTYPE / markup
// declaration when DTDs are not permitted (the default). DTDs are an XXE / entity-expansion
// attack surface, are omitted by canonicalization, and do not appear in conformant XML-DSig /
// XAdES documents; pass AllowDTD to accept them.
var ErrDirectiveNotAllowed = xmltree.ErrDirectiveNotAllowed

// ParseOption configures Parse.
type ParseOption = xmltree.Option

// AllowDTD opts into accepting documents that contain a DOCTYPE / markup declaration (off by
// default). DTD-bearing documents are parsed unmodified, so the §3.3.3 attribute-value
// normalization is not applied to them.
func AllowDTD() ParseOption { return xmltree.AllowDTD() }

// Parse reads XML into an etree.Document with the corrections the W3C canonicalization input
// model requires but encoding/xml (and thus a plain etree parse) omits:
//
//   - XML 1.0 §2.11 end-of-line normalization over the WHOLE document — including comments and
//     processing instructions, where encoding/xml does not normalize #xD/CRLF.
//   - XML 1.0 §3.3.3 attribute-value normalization (literal whitespace → a single space, while
//     character/entity references survive).
//   - duplicate-attribute preservation, so duplicate-Id wrapping attempts stay visible to ID
//     resolution and digesting.
//   - DTD rejection (see AllowDTD).
//
// Documents that will be signed or verified MUST be parsed with this function. A tree parsed
// with etree directly canonicalizes differently from conformant implementations and yields
// non-interoperable or failing signatures.
func Parse(data []byte, opts ...ParseOption) (*etree.Document, error) {
	return xmltree.Parse(data, opts...)
}

// ParseString is Parse for a string.
func ParseString(s string, opts ...ParseOption) (*etree.Document, error) {
	return xmltree.ParseString(s, opts...)
}
