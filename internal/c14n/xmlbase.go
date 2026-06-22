package c14n

import (
	"net/url"
	"strings"
)

// This file implements the Canonical XML 1.1 "join-URI-References" fix-up for xml:base
// (canonicalization.md §6 / C14N 1.1 §2.4): when an apex element's ancestors are omitted
// from the node-set, their xml:base values are combined with the apex's own into a single
// relative reference, using a modified RFC 3986 §5.2 resolution. The modifications keep
// leading "../" segments, collapse repeated "/", append "/" to a trailing "..", and keep a
// relative result relative.

// joinXMLBase reduces the ordered xml:base values (outermost ancestor first, the apex's own
// value last) to a single value. It is called only when at least one omitted ancestor had an
// xml:base attribute.
func joinXMLBase(values []string) string {
	result := values[0]
	for _, v := range values[1:] {
		result = joinURIReference(result, v)
	}
	return result
}

// joinURIReference resolves reference ref against base per the modified RFC 3986 §5.2.
func joinURIReference(base, ref string) string {
	if i := strings.IndexByte(ref, '#'); i >= 0 {
		ref = ref[:i] // ignore the reference's fragment
	}
	if hasScheme(ref) {
		return ref // an absolute reference replaces the base
	}
	// An absolute base (with a scheme) resolves by standard RFC 3986; the C14N
	// modifications (keep leading "../", relative result) apply only to relative bases.
	// net/url produces the correct result for well-formed absolute xml:base values; for
	// malformed ones (e.g. whitespace in the URI) it may percent-encode or normalize, but
	// such values are not canonically defined and do not occur in conformant documents. A
	// base that fails to parse falls through to the relative algorithm (deterministic).
	if hasScheme(base) {
		if b, err := url.Parse(base); err == nil {
			if r, err := url.Parse(ref); err == nil {
				return b.ResolveReference(r).String()
			}
		}
	}
	base = preParseBase(base)
	if strings.HasPrefix(ref, "/") {
		return removeDotSegmentsMod(ref)
	}
	if ref == "" {
		return base
	}
	return removeDotSegmentsMod(mergePath(base, ref))
}

// preParseBase replaces a trailing ".." segment with "../" so it is treated as a directory,
// per the C14N 1.1 modification to RFC 3986 §5.2.1.
func preParseBase(base string) string {
	if base == ".." {
		return "../"
	}
	if strings.HasSuffix(base, "/..") {
		return base + "/"
	}
	return base
}

// mergePath merges a base path with a relative reference per RFC 3986 §5.3.3: the reference
// is appended to all but the last segment of the base.
func mergePath(base, ref string) string {
	if i := strings.LastIndexByte(base, '/'); i >= 0 {
		return base[:i+1] + ref
	}
	return ref
}

// removeDotSegmentsMod is RFC 3986 §5.2.4 modified for C14N 1.1: leading ".." segments are
// kept (a relative path stays relative), repeated "/" are collapsed, and a trailing ".."
// yields a trailing "/".
func removeDotSegmentsMod(path string) string {
	if path == "" {
		return ""
	}
	leadingSlash := strings.HasPrefix(path, "/")
	trailingSlash := strings.HasSuffix(path, "/")

	var raw []string
	for s := range strings.SplitSeq(path, "/") {
		if s != "" { // also collapses runs of '/'
			raw = append(raw, s)
		}
	}

	var out []string
	for _, seg := range raw {
		switch seg {
		case ".":
			// drop
		case "..":
			if len(out) > 0 && out[len(out)-1] != ".." {
				out = out[:len(out)-1]
			} else if !leadingSlash {
				out = append(out, "..") // keep leading ".." for a relative path
			}
			// for an absolute path, ".." at the root is discarded
		default:
			out = append(out, seg)
		}
	}

	res := strings.Join(out, "/")
	if leadingSlash {
		res = "/" + res
	}
	// Restore a trailing slash when the input ended with one, or append one to a trailing
	// ".." segment (the modification), but never turn an empty result into "/".
	if res != "" && !strings.HasSuffix(res, "/") && (trailingSlash || (len(raw) > 0 && raw[len(raw)-1] == "..")) {
		res += "/"
	}
	return res
}

// hasScheme reports whether s begins with a URI scheme (RFC 3986: ALPHA *( ALPHA / DIGIT /
// "+" / "-" / "." ) ":") before any path separator.
func hasScheme(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == ':':
			return i > 0
		case isAlpha(c):
			// ok in any position
		case (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.':
			if i == 0 {
				return false // scheme must start with a letter
			}
		default:
			return false // '/', '?', '#', etc. before ':' => no scheme
		}
	}
	return false
}

func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
