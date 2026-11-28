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
// appear in conformant XML-DSig/XAdES documents (docs/specs/security.md §5).
func normalizeAttributeWhitespace(src []byte) (out []byte, hasDirective bool) {
	if bytes.IndexByte(src, '\r') < 0 {
		if clean, dir := scanCleanNoCR(src); clean || dir {
			return src, dir
		}
	} else {
		src = normalizeLineEndings(src)
	}

	out = make([]byte, 0, len(src))
	i, n := 0, len(src)
	for i < n {
		rel := bytes.IndexByte(src[i:], '<')
		if rel < 0 {
			out = append(out, src[i:]...)
			break
		}
		if rel > 0 {
			out = append(out, src[i:i+rel]...)
			i += rel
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

// scanCleanNoCR scans src (which already contains no '\r') without allocating. It returns
// (true, false) when src contains no markup directive and no literal '\t' or '\n' inside any
// attribute value (the common case, allowing src to be parsed zero-copy), (false, true) when a
// markup directive is encountered, or (false, false) when literal attribute whitespace requires
// rewriting.
func scanCleanNoCR(src []byte) (clean bool, hasDirective bool) {
	n := len(src)
	if bytes.IndexByte(src, '\t') < 0 && bytes.IndexByte(src, '\n') < 0 && bytes.Index(src, []byte("<!")) < 0 {
		return true, false
	}
	i := 0
	for i < n {
		rel := bytes.IndexByte(src[i:], '<')
		if rel < 0 {
			return true, false
		}
		i += rel
		if i+1 < n && src[i+1] == '!' {
			if bytes.HasPrefix(src[i:], []byte("<!--")) {
				i = advanceDelimited(src, i, 4, "-->")
				continue
			}
			if bytes.HasPrefix(src[i:], []byte("<![CDATA[")) {
				i = advanceDelimited(src, i, 9, "]]>")
				continue
			}
			return false, true
		}
		if i+1 < n && src[i+1] == '?' {
			i = advanceDelimited(src, i, 2, "?>")
			continue
		}
		j := i + 1
		for j < n {
			c := src[j]
			if c == '>' {
				j++
				break
			}
			if c == '"' || c == '\'' {
				quote := c
				j++
				for j < n && src[j] != quote {
					if src[j] == '\t' || src[j] == '\n' {
						return false, false
					}
					j++
				}
				if j < n {
					j++
				}
				continue
			}
			j++
		}
		i = j
	}
	return true, false
}

func advanceDelimited(src []byte, start, openLen int, close string) int {
	searchFrom := min(start+openLen, len(src))
	rel := bytes.Index(src[searchFrom:], []byte(close))
	if rel < 0 {
		return len(src)
	}
	return searchFrom + rel + len(close)
}

// normalizeLineEndings applies XML 1.0 §2.11 end-of-line normalization to the whole source:
// #xD#xA and any lone #xD become a single #xA. Returns src unchanged when it contains no #xD.
func normalizeLineEndings(src []byte) []byte {
	first := bytes.IndexByte(src, '\r')
	if first < 0 {
		return src
	}
	out := make([]byte, 0, len(src))
	spanStart := 0
	i := first
	for i < len(src) {
		out = append(out, src[spanStart:i]...)
		out = append(out, '\n')
		if i+1 < len(src) && src[i+1] == '\n' {
			i += 2 // consume the #xA of a #xD#xA pair
		} else {
			i++
		}
		spanStart = i
		rel := bytes.IndexByte(src[i:], '\r')
		if rel < 0 {
			break
		}
		i += rel
	}
	out = append(out, src[spanStart:]...)
	return out
}

// skipDelimited copies src[start:] up to and including the first close after the open
// marker, returning the index just past it. An unterminated construct copies the remainder.
func skipDelimited(out *[]byte, src []byte, start int, open, close string) int {
	end := advanceDelimited(src, start, len(open), close)
	*out = append(*out, src[start:end]...)
	return end
}

// copyTag copies a start/end/empty-element tag, normalizing attribute-value whitespace. It
// ends just past the tag's closing '>'.
func copyTag(out *[]byte, src []byte, start int) int {
	n := len(src)
	spanStart := start
	j := start + 1
	for j < n {
		c := src[j]
		switch c {
		case '"', '\'':
			*out = append(*out, src[spanStart:j+1]...)
			j = normalizeAttrValue(out, src, j+1, c)
			spanStart = j
		case '>':
			*out = append(*out, src[spanStart:j+1]...)
			return j + 1
		default:
			j++
		}
	}
	*out = append(*out, src[spanStart:j]...)
	return j
}

// normalizeAttrValue copies an attribute value starting at i (just inside the opening quote)
// up to and including the closing quote, replacing each literal whitespace character with a
// single space. Character and entity references need no special handling: their characters
// (& # x digits letters ;) are never whitespace, so they pass through unchanged and remain
// references for the parser to expand. Returns the index just past the closing quote.
func normalizeAttrValue(out *[]byte, src []byte, i int, quote byte) int {
	n := len(src)
	spanStart := i
	for i < n {
		c := src[i]
		switch c {
		case quote:
			*out = append(*out, src[spanStart:i+1]...)
			return i + 1
		case '\r':
			*out = append(*out, src[spanStart:i]...)
			*out = append(*out, ' ')
			if i+1 < n && src[i+1] == '\n' {
				i += 2 // CR-LF counts as a single line break
			} else {
				i++
			}
			spanStart = i
		case '\n', '\t':
			*out = append(*out, src[spanStart:i]...)
			*out = append(*out, ' ')
			i++
			spanStart = i
		default:
			i++
		}
	}
	*out = append(*out, src[spanStart:i]...)
	return i
}
