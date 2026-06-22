// Package xmltree parses XML into a beevik/etree tree with the corrections this library
// needs for canonicalization that encoding/xml does not perform on its own.
package xmltree

import "bytes"

// normalizeAttributeWhitespace runs the two corrections encoding/xml does not perform that the
// canonicalization input model requires (XML 1.0 §2.11 + §3.3.3, Canonical XML 1.0 §2.1):
//
//  1. End-of-line normalization over the WHOLE source (XML 1.0 §2.11): the two-character
//     sequence #xD#xA and any #xD not followed by #xA are translated to a single #xA, "before
//     parsing". encoding/xml does this only for CharData, NOT for comments or processing
//     instructions, so a #xD/CRLF inside a signed comment/PI would otherwise canonicalize with a
//     raw #xD byte and mismatch every conformant implementation (Windows-authored XML breaks).
//  2. Attribute-value normalization (XML 1.0 §3.3.3): within every attribute value, each literal
//     whitespace character (now #x9 or #xA after step 1) is replaced by a single space (#x20),
//     while character and entity references are copied verbatim so reference-introduced
//     whitespace (e.g. &#x9;) survives and is later escaped by canonicalization. Everything
//     outside attribute values is copied unchanged.
//
// hasDirective reports that the source contains a markup declaration (a DOCTYPE or other
// <!…> that is not a comment or CDATA). Such documents are rejected by Parse: DTDs are an
// XXE / entity-expansion attack surface, are omitted by canonicalization anyway, and do not
// appear in conformant XML-DSig/XAdES documents (docs/spec/security.md §5).
func normalizeAttributeWhitespace(src []byte) (out []byte, hasDirective bool) {
	src = normalizeLineEndings(src)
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

// normalizeLineEndings applies XML 1.0 §2.11 end-of-line normalization to the whole source:
// #xD#xA and any lone #xD become a single #xA. Returns src unchanged when it contains no #xD.
func normalizeLineEndings(src []byte) []byte {
	if bytes.IndexByte(src, '\r') < 0 {
		return src
	}
	out := make([]byte, 0, len(src))
	for i := 0; i < len(src); i++ {
		if src[i] == '\r' {
			out = append(out, '\n')
			if i+1 < len(src) && src[i+1] == '\n' {
				i++ // consume the #xA of a #xD#xA pair
			}
			continue
		}
		out = append(out, src[i])
	}
	return out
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
