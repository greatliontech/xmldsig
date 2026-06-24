package xmltree

import (
	"errors"
	"strings"
	"testing"
)

// TestXTCovNormalizeAttrValueCR exercises normalizeAttrValue's carriage-return handling
// directly. Within the full normalizeAttributeWhitespace pipeline a '\r' can never reach
// normalizeAttrValue (normalizeLineEndings rewrites every #xD to #xA over the whole source
// first), so the '\r' arm — including its CR-LF-as-one-break and lone-CR sub-branches — is
// only reachable by calling the helper directly. It is a standalone correctness contract
// (XML 1.0 §3.3.3 / §2.11): a CR or CR-LF inside an attribute value collapses to a single
// space, and CR-LF must be consumed as ONE line break, not two spaces.
func TestXTCovNormalizeAttrValueCR(t *testing.T) {
	cases := []struct {
		name    string
		in      string // bytes just inside the opening quote, through the closing quote
		want    string // appended to out
		wantEnd int    // index just past the closing quote
	}{
		{"lone CR -> single space", "p\rq\"", `p q"`, 4},
		{"CR-LF -> single space (one break)", "p\r\nq\"", `p q"`, 5},
		{"CR immediately before closing quote", "p\r\"", `p "`, 3},
		{"CR at end of source, no LF, no quote", "p\r", "p ", 2},
		{"CR followed by LF then end (no quote)", "p\r\n", "p ", 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out []byte
			end := normalizeAttrValue(&out, []byte(tc.in), 0, '"')
			if string(out) != tc.want {
				t.Errorf("out = %q, want %q", string(out), tc.want)
			}
			if end != tc.wantEnd {
				t.Errorf("end = %d, want %d", end, tc.wantEnd)
			}
		})
	}
}

// TestXTCovNormalizeAttrValueCRLFNotTwoSpaces pins the load-bearing distinction in the CR-LF
// branch: a #xD#xA pair must collapse to ONE space and advance the index by two. A regression
// that treated CR and LF independently would emit two spaces and is the exact byte-corruption
// this guards (a single signed CR-LF in an attribute value must canonicalize identically to a
// conformant processor's single #x20).
func TestXTCovNormalizeAttrValueCRLFNotTwoSpaces(t *testing.T) {
	var out []byte
	end := normalizeAttrValue(&out, []byte("a\r\nb\""), 0, '"')
	if got := string(out); got != `a b"` {
		t.Fatalf("CR-LF collapsed to %q, want %q (one space, not two)", got, `a b"`)
	}
	if end != 5 {
		t.Fatalf("CR-LF consumed to index %d, want 5 (two bytes for one break)", end)
	}
}

// TestXTCovNormalizeAttrValueUnterminated covers the fail-soft fallthrough: an attribute value
// with no closing quote copies the remainder and returns len(src) rather than reading out of
// bounds. The scanner must terminate (no panic, no infinite loop) on truncated/hostile input.
func TestXTCovNormalizeAttrValueUnterminated(t *testing.T) {
	src := []byte("pq") // no closing quote anywhere
	var out []byte
	end := normalizeAttrValue(&out, src, 0, '"')
	if end != len(src) {
		t.Errorf("unterminated attr value returned end=%d, want len(src)=%d", end, len(src))
	}
	if string(out) != "pq" {
		t.Errorf("unterminated attr value out=%q, want %q", string(out), "pq")
	}
}

// TestXTCovUnterminatedConstructs covers the fail-soft branches of the whole-source scanner via
// the public normalizeAttributeWhitespace entry: a delimited construct (comment/CDATA/PI) or a
// tag with no terminator must copy the remainder verbatim and stop, never read past the buffer.
// hasDirective must stay false for these (they are not markup declarations), and the visible
// bytes must be preserved 1:1 so a truncated document can still be rejected by the parser rather
// than silently mutated. (CDATA/PI exercise skipDelimited; the bare tags exercise copyTag.)
func TestXTCovUnterminatedConstructs(t *testing.T) {
	cases := []struct {
		name string
		in   string
	}{
		{"unterminated comment", "<a><!--unterminated comment"},
		{"unterminated CDATA", "<a><![CDATA[no close here"},
		{"unterminated PI", "<a><?pi never ends"},
		{"unterminated tag with attr (no '>')", "<a x=\"y\""},
		{"unterminated bare tag (no '>')", "<abc"},
		{"tag truncated mid-attr-name", "<a foo"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, dir := normalizeAttributeWhitespace([]byte(tc.in))
			if dir {
				t.Errorf("hasDirective = true, want false for %q", tc.in)
			}
			// Fail-soft contract: bytes outside attribute values are copied unchanged, and the
			// input here has no literal whitespace inside any attribute value, so the output must
			// equal the input byte-for-byte (no drop, no add, no relocation, no hang).
			if string(out) != tc.in {
				t.Errorf("scanner mutated truncated input\n in  %q\n out %q", tc.in, string(out))
			}
		})
	}
}

// TestXTCovSkipDelimitedTerminatedVsNot pins skipDelimited's two arms against each other through
// the public entry: a terminated comment stops just past its "-->" and resumes normalizing the
// following tag's attribute whitespace, whereas an unterminated one copies the tail verbatim. The
// terminated case proves the close marker is found and content after it is still normalized; the
// distinction is what a "search to end of buffer on missing close" regression would erase.
func TestXTCovSkipDelimitedTerminatedVsNot(t *testing.T) {
	// Terminated: comment closed, then a following attr with a literal tab is normalized.
	term, dir := normalizeAttributeWhitespace([]byte("<!--c--><a x=\"p\tq\"/>"))
	if dir {
		t.Fatalf("terminated comment flagged as directive")
	}
	if got := string(term); got != `<!--c--><a x="p q"/>` {
		t.Fatalf("terminated comment: got %q", got)
	}
	// Unterminated: the would-be following tag is INSIDE the unclosed comment, so its attribute
	// whitespace is NOT normalized (the literal tab survives) — proving skipDelimited swallowed
	// the remainder rather than finding a phantom close.
	unterm, _ := normalizeAttributeWhitespace([]byte("<!--c <a x=\"p\tq\"/>"))
	if !strings.ContainsRune(string(unterm), '\t') {
		t.Fatalf("unterminated comment lost its literal tab; remainder was wrongly normalized: %q", string(unterm))
	}
}

// TestXTCovParseRejectsMalformedXML covers Parse's ReadFromBytes error path: a well-formed
// scan that yields bytes etree cannot parse (mismatched / unclosed / garbage markup) must
// surface the parser error, not a nil document. None of these is a directive, so they reach
// ReadFromBytes rather than the DTD rejection.
func TestXTCovParseRejectsMalformedXML(t *testing.T) {
	for _, in := range []string{
		"<a><b></a>",        // mismatched end tag
		"<a>",               // unclosed element
		"not xml at all <<", // garbage after text
		"<a x=>",            // malformed attribute
	} {
		doc, err := ParseString(in)
		if err == nil {
			t.Errorf("ParseString(%q): err=nil, want a parse error", in)
		}
		if doc != nil {
			t.Errorf("ParseString(%q): doc=%v, want nil on error", in, doc)
		}
		// It must be a genuine parse error, not one of our policy errors.
		if errors.Is(err, ErrDirectiveNotAllowed) || errors.Is(err, ErrTraversalLimit) {
			t.Errorf("ParseString(%q): err=%v, want a raw parse error not a policy error", in, err)
		}
	}
}

// TestXTCovParseRootlessDocument covers checkTraversalLimits' root==nil early return: a document
// that parses successfully but has no element root (only a comment, a PI, or nothing) must return
// a nil error — not panic on the nil root and not falsely trip the traversal limit. Belt-and-
// braces: even with limits clamped to 1/1 a rootless doc passes, because there is nothing to walk.
func TestXTCovParseRootlessDocument(t *testing.T) {
	for _, in := range []string{
		"<!-- only a comment -->",
		"<?pi only a processing instruction?>",
		"",
	} {
		doc, err := ParseString(in, WithLimits(1, 1))
		if err != nil {
			t.Errorf("ParseString(%q) rootless: err=%v, want nil", in, err)
			continue
		}
		if doc == nil {
			t.Fatalf("ParseString(%q) rootless: doc=nil, want a document", in)
		}
		if doc.Root() != nil {
			t.Errorf("ParseString(%q): expected a rootless document, got root %v", in, doc.Root())
		}
	}
}
