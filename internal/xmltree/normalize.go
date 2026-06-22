// Package xmltree parses XML into a beevik/etree tree with the corrections this library
// needs for canonicalization that encoding/xml does not perform on its own.
package xmltree

import "bytes"

// normalizeAttributeWhitespace applies XML 1.0 §3.3.3 attribute-value normalization to raw
// XML source. Within every attribute value, each literal whitespace character — tab (#x9),
// line feed (#xA), carriage return (#xD), and a CR-LF pair as one line break — is replaced
// by a single space (#x20), while character and entity references are copied verbatim so
// that reference-introduced whitespace (e.g. &#x9;) survives parsing and is later escaped by
// canonicalization. Everything outside attribute values — element text, comments, CDATA
// sections, processing instructions, and the document type declaration — is copied unchanged.
//
// encoding/xml (and thus etree) performs neither this normalization nor the
// literal-vs-reference distinction it depends on, so this preprocessing runs before parsing.
// Without it, a literal tab/newline in an attribute value would be over-escaped to &#x9;/&#xA;
// in canonical output instead of normalized to a space, breaking interop with conformant
// implementations (docs/spec/canonicalization.md §8.1).
//
// hasDirective reports that the source contains a markup declaration (a DOCTYPE or other
// <!…> that is not a comment or CDATA). Such documents are rejected by Parse: DTDs are an
// XXE / entity-expansion attack surface, are omitted by canonicalization anyway, and do not
// appear in conformant XML-DSig/XAdES documents (docs/spec/security.md §5).
func normalizeAttributeWhitespace(src []byte) (out []byte, hasDirective bool) {
	out = make([]byte, 0, len(src))
	i, n := 0, len(src)
	for i < n {
		if src[i] != '<' {
			out = append(out, src[i])
			i++
			continue
		}
		switch {
		case bytes.HasPrefix(src[i:], []byte("<!--")):
			i = skipDelimited(&out, src, i, "<!--", "-->")
		case bytes.HasPrefix(src[i:], []byte("<![CDATA[")):
			i = skipDelimited(&out, src, i, "<![CDATA[", "]]>")
		case bytes.HasPrefix(src[i:], []byte("<?")):
			i = skipDelimited(&out, src, i, "<?", "?>")
		case bytes.HasPrefix(src[i:], []byte("<!")):
			// A markup declaration (DOCTYPE/ENTITY/…). Flag it and stop; the remainder is
			// copied unchanged since Parse turns this into an error rather than parsing it.
			out = append(out, src[i:]...)
			return out, true
		default:
			i = copyTag(&out, src, i)
		}
	}
	return out, false
}

// skipDelimited copies src[start:] up to and including the first close after the open
// marker, returning the index just past it. An unterminated construct copies the remainder.
func skipDelimited(out *[]byte, src []byte, start int, open, close string) int {
	searchFrom := min(start+len(open), len(src))
	rel := bytes.Index(src[searchFrom:], []byte(close))
	if rel < 0 {
		*out = append(*out, src[start:]...)
		return len(src)
	}
	end := searchFrom + rel + len(close)
	*out = append(*out, src[start:end]...)
	return end
}

// copyTag copies a start/end/empty-element tag, normalizing attribute-value whitespace. It
// ends just past the tag's closing '>'.
func copyTag(out *[]byte, src []byte, start int) int {
	n := len(src)
	*out = append(*out, '<')
	j := start + 1
	for j < n {
		c := src[j]
		switch c {
		case '"', '\'':
			*out = append(*out, c)
			j = normalizeAttrValue(out, src, j+1, c)
		case '>':
			*out = append(*out, '>')
			return j + 1
		default:
			*out = append(*out, c)
			j++
		}
	}
	return j
}

// normalizeAttrValue copies an attribute value starting at i (just inside the opening quote)
// up to and including the closing quote, replacing each literal whitespace character with a
// single space. Character and entity references need no special handling: their characters
// (& # x digits letters ;) are never whitespace, so they pass through unchanged and remain
// references for the parser to expand. Returns the index just past the closing quote.
func normalizeAttrValue(out *[]byte, src []byte, i int, quote byte) int {
	n := len(src)
	for i < n {
		c := src[i]
		switch c {
		case quote:
			*out = append(*out, c)
			return i + 1
		case '\r':
			*out = append(*out, ' ')
			if i+1 < n && src[i+1] == '\n' {
				i += 2 // CR-LF counts as a single line break
			} else {
				i++
			}
		case '\n', '\t':
			*out = append(*out, ' ')
			i++
		default:
			*out = append(*out, c)
			i++
		}
	}
	return i
}
