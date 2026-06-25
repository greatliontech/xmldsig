package c14n

import (
	"strings"
)

// This file implements the Canonical XML 1.1 "join-URI-References" fix-up for xml:base
// (C14N 1.1 §2.4): when an apex element's ancestors are omitted
// from the node-set, their xml:base values are combined with the apex's own into a single
// relative reference, using a modified RFC 3986 §5.2 resolution. The modifications keep
// leading "../" segments, collapse repeated "/", append "/" to a trailing "..", and keep a
// relative result relative.

// NOTE on spec conformance vs libxml2: this implementation follows the C14N 1.1 §2.4 algorithm and
// reproduces every worked example the REC states verbatim — `"abc/"`⊕`"../"`→`""`, `"../"`⊕`"../"`→
// `"../../"`, `".."`⊕`".."`→`"../../"`, and the headline `<a foo/bar><b ..><c ..><d x>` fragment
// (all ancestors omitted) → `"../x"`. It also matches libxml2 on absolute-outermost-base chains (the
// realistic XAdES case). libxml2 *deviates* from the REC's stated examples in a relative-OUTERMOST
// corner (e.g. it emits `".."`⊕`".."` as `"../.."`, dropping the REC's trailing slash); that corner
// is unreachable in real signed documents (a relative xml:base on an omitted ancestor of a C14N-1.1
// canonicalized fragment) and the REC governs, so this code intentionally does NOT match libxml2
// there. Do not "fix" toward libxml2 without re-reading §2.4 — it would break the stated examples.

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

// joinURIReference resolves reference ref against base per the modified RFC 3986 §5.2 that
// C14N 1.1 §2.4 prescribes. The modified algorithm (keep leading "../", collapse repeated "/",
// trailing ".." → "/") is applied uniformly to the path of both absolute and relative bases — an
// absolute base is split into its scheme+authority prefix and its path, the path is resolved by
// the same algorithm, and the prefix is restored.
func joinURIReference(base, ref string) string {
	if i := strings.IndexByte(ref, '#'); i >= 0 {
		ref = ref[:i] // ignore the reference's fragment
	}
	if hasScheme(ref) {
		return ref // an absolute reference replaces the base
	}

	prefix := ""
	if hasScheme(base) {
		prefix, base = splitURIPath(base) // resolve only the path; restore scheme+authority after
		if base == "" {
			base = "/" // authority with empty path merges as if the path were "/" (RFC 3986 §5.3.3)
		}
	}
	base = preParseBase(base)
	if strings.HasPrefix(ref, "/") {
		return prefix + removeDotSegmentsMod(ref)
	}
	if ref == "" {
		return prefix + base
	}
	return prefix + removeDotSegmentsMod(mergePath(base, ref))
}

// splitURIPath splits an absolute URI into the part up to and including the authority, and the
// path: "http://h/a/b" → ("http://h", "/a/b"); "http://h" → ("http://h", ""); "urn:x" →
// ("urn:", "x").
func splitURIPath(uri string) (prefix, path string) {
	colon := strings.IndexByte(uri, ':')
	afterScheme := colon + 1
	if strings.HasPrefix(uri[afterScheme:], "//") {
		rest := uri[afterScheme+2:]
		if j := strings.IndexByte(rest, '/'); j >= 0 {
			authEnd := afterScheme + 2 + j
			return uri[:authEnd], uri[authEnd:]
		}
		return uri, "" // authority only, no path
	}
	return uri[:afterScheme], uri[afterScheme:]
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
