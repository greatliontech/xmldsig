package c14n

import (
	"errors"
	"testing"

	"github.com/beevik/etree"
)

// This file targets the genuinely-uncovered error/rejection/edge branches of the c14n
// engine identified from a coverage profile: nil/no-root guards, excluded-subtree pruning
// (both as apex and as child / document root), top-level comments BEFORE the document
// element, attribute-value '<' escaping, element-child processing instructions, the
// implicit-xml-prefix never-redeclared rule, exclusive-c14n utilized-but-unbound prefixes,
// V10 apex own-vs-inherited xml:* fix-up, and the xml:base join fix-up's reference paths
// (fragment strip, absolute-reference replacement, absolute-path reference, non-authority
// scheme split, empty path). It reuses the package's own parse() helper from c14n_test.go.
// Per-package collision tag: c14ncov.

// c14ncovExcluded builds an Excluded option map for the given elements.
func c14ncovExcluded(els ...*etree.Element) map[*etree.Element]bool {
	m := make(map[*etree.Element]bool, len(els))
	for _, e := range els {
		m[e] = true
	}
	return m
}

// --- Guard / error returns (c14n.go) ---

func TestTSACovNilElementRejected(t *testing.T) {
	// Canonicalize must reject a nil element in the node-set rather than panic.
	_, err := Canonicalize(Options{Version: V10}, nil)
	if err == nil {
		t.Fatal("nil element: want error, got nil")
	}
}

func TestC14NCovNilElementAmongValid(t *testing.T) {
	// A nil anywhere in the variadic node-set is rejected (not just as the sole arg).
	doc := parse(t, `<a/>`)
	if _, err := Canonicalize(Options{Version: V10}, doc.Root(), nil); err == nil {
		t.Fatal("nil among valid: want error, got nil")
	}
}

func TestC14NCovDocumentNoRootRejected(t *testing.T) {
	// A document with no root element must error, not panic on a nil Root().
	doc := etree.NewDocument()
	if _, err := CanonicalizeDocument(Options{Version: V10}, doc); err == nil {
		t.Fatal("no root: want error, got nil")
	}
}

func TestC14NCovDocumentUnknownVersionRejected(t *testing.T) {
	// validate() is enforced on the document path too (mirrors the element path).
	doc := parse(t, `<a/>`)
	if _, err := CanonicalizeDocument(Options{Version: Version(123)}, doc); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("unknown version on doc path: got %v, want ErrUnsupported", err)
	}
}

// --- Excluded-subtree pruning (c14n.go / serialize.go) ---

func TestC14NCovExcludedApexProducesNoOutput(t *testing.T) {
	// An apex that is itself in the Excluded set produces no output (the subtree is pruned).
	doc := parse(t, `<a><b/></a>`)
	root := doc.Root()
	got, err := Canonicalize(Options{Version: V10, Excluded: c14ncovExcluded(root)}, root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("excluded apex: want empty output, got %q", got)
	}
}

func TestC14NCovExcludedDocumentRootProducesNoElement(t *testing.T) {
	// On the document path, an excluded root element emits no element octets.
	doc := parse(t, `<a>x</a>`)
	got, err := CanonicalizeDocument(Options{Version: V10, Excluded: c14ncovExcluded(doc.Root())}, doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("excluded doc root: want empty output, got %q", got)
	}
}

func TestC14NCovExcludedChildPruned(t *testing.T) {
	// A child element in the Excluded set (the enveloped ds:Signature case) is dropped while
	// its siblings are retained.
	doc := parse(t, `<a><b>keep</b><sig>drop</sig></a>`)
	root := doc.Root()
	sig := root.ChildElements()[1]
	got, err := Canonicalize(Options{Version: V10, Excluded: c14ncovExcluded(sig)}, root)
	if err != nil {
		t.Fatal(err)
	}
	if want := `<a><b>keep</b></a>`; string(got) != want {
		t.Errorf("excluded child:\n got %q\nwant %q", got, want)
	}
}

// --- Top-level comments before/after the document element (CanonicalizeDocument) ---

func TestC14NCovCommentBeforeRoot(t *testing.T) {
	// A comment that precedes the document element is emitted, then a newline, per the
	// leading-newline rule of Canonical XML 1.0 §2.4 (the pre-root branch).
	doc := parse(t, "<!-- pre -->\n<doc>x</doc>\n<!-- post -->")
	got, err := CanonicalizeDocument(Options{Version: V10, WithComments: true}, doc)
	if err != nil {
		t.Fatal(err)
	}
	const want = "<!-- pre -->\n<doc>x</doc>\n<!-- post -->"
	if string(got) != want {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
	// Without WithComments, BOTH the pre-root and post-root comments are dropped.
	got, err = CanonicalizeDocument(Options{Version: V10}, doc)
	if err != nil {
		t.Fatal(err)
	}
	if want := `<doc>x</doc>`; string(got) != want {
		t.Errorf("no-comments:\n got %q\nwant %q", got, want)
	}
}

// --- Escaping / serialization edge branches (serialize.go) ---

func TestTSACovAttrLessThanEscaped(t *testing.T) {
	// writeEscapedAttr must escape '<' in an attribute value to &lt; (Canonical XML 1.0 §3.4).
	doc := parse(t, `<a x="&lt;tag&gt;&amp;"/>`)
	got, err := Canonicalize(Options{Version: V10}, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	// '>' is NOT escaped in attribute values; '<' and '&' are.
	if want := `<a x="&lt;tag>&amp;"></a>`; string(got) != want {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
}

func TestC14NCovElementChildProcInst(t *testing.T) {
	// A processing instruction that is a CHILD of an element (not a top-level PI) is emitted
	// inline by the element serializer.
	doc := parse(t, `<a><?pi some data?>txt</a>`)
	got, err := Canonicalize(Options{Version: V10}, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if want := `<a><?pi some data?>txt</a>`; string(got) != want {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
}

func TestC14NCovXmlPrefixNeverRedeclared(t *testing.T) {
	// An explicit (legal) redeclaration of the reserved xml prefix must NOT appear in
	// canonical output: the implicit binding is never re-emitted (renderNamespaces xml skip).
	doc := parse(t, `<a xmlns:xml="http://www.w3.org/XML/1998/namespace"><b xml:lang="en"/></a>`)
	got, err := Canonicalize(Options{Version: V10}, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if want := `<a><b xml:lang="en"></b></a>`; string(got) != want {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
}

// --- V10 apex xml:* fix-up: own-attribute present-marking (inheritedXMLAttrsV10) ---

func TestC14NCovV10ApexOwnXMLAttrWins(t *testing.T) {
	// V10 simple-inheritance: the apex's OWN xml:lang is marked present and the ancestor's
	// xml:lang is NOT inherited over it, while an ancestor xml:space the apex lacks IS
	// inherited. This drives the present-marking loop over the apex's own xml:* attributes.
	doc := parse(t, `<a xml:lang="en" xml:space="preserve"><d xml:lang="fr">x</d></a>`)
	d := doc.Root().ChildElements()[0]
	got, err := Canonicalize(Options{Version: V10}, d)
	if err != nil {
		t.Fatal(err)
	}
	if want := `<d xml:lang="fr" xml:space="preserve">x</d>`; string(got) != want {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
}

// --- Exclusive c14n: utilized-but-unbound prefix (exclusive.go) ---

func TestTSACovExclusiveUnboundElementPrefix(t *testing.T) {
	// An element whose prefix is visibly utilized but bound to NOTHING in scope renders no
	// namespace node for it (there is no binding to emit) — the utilized-but-!ok branch.
	doc := parse(t, `<root><q:b>x</q:b></root>`)
	b := doc.Root().ChildElements()[0]
	got, err := Canonicalize(Options{Version: Exclusive}, b)
	if err != nil {
		t.Fatal(err)
	}
	if want := `<q:b>x</q:b>`; string(got) != want {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
}

func TestTSACovExclusiveUnboundAttrPrefix(t *testing.T) {
	// An attribute prefix that is utilized but unbound likewise renders no xmlns declaration.
	doc := parse(t, `<a xmlns:p="urn:p"><p:b q:x="1"/></a>`)
	b := doc.Root().ChildElements()[0]
	got, err := Canonicalize(Options{Version: Exclusive}, b)
	if err != nil {
		t.Fatal(err)
	}
	// p IS bound and utilized (rendered); q is utilized but unbound (no xmlns:q emitted).
	if want := `<p:b xmlns:p="urn:p" q:x="1"></p:b>`; string(got) != want {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
}

func TestTSACovExclusivePrefixListUnbound(t *testing.T) {
	// A PrefixList prefix that is not in scope at the apex contributes no declaration: it is
	// utilized (forced inclusive) but unbound, so the !ok branch skips it.
	doc := parse(t, `<root xmlns:p="urn:p"><a>x</a></root>`)
	a := doc.Root().ChildElements()[0]
	got, err := Canonicalize(Options{Version: Exclusive, InclusivePrefixes: []string{"absent"}}, a)
	if err != nil {
		t.Fatal(err)
	}
	if want := `<a>x</a>`; string(got) != want {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
}

// --- xml:base join fix-up reference paths (xmlbase.go) ---

func TestTSACovJoinURIReferenceEdges(t *testing.T) {
	cases := []struct{ name, base, ref, want string }{
		{
			// The reference's fragment is ignored before resolution.
			name: "ref fragment stripped",
			base: "http://x/dir/page", ref: "other#frag", want: "http://x/dir/other",
		},
		{
			// An absolute reference replaces the base entirely (hasScheme(ref)).
			name: "absolute ref replaces base",
			base: "http://x/dir/", ref: "https://y/z", want: "https://y/z",
		},
		{
			// A reference starting with '/' is resolved against the base's scheme+authority
			// prefix only (the path is replaced).
			name: "absolute-path ref",
			base: "http://x/a/b/c", ref: "/p/q", want: "http://x/p/q",
		},
		{
			// A non-authority absolute base (urn:) splits at the scheme; its opaque path is
			// merged with the relative reference (splitURIPath non-authority branch).
			name: "non-authority scheme base",
			base: "urn:isbn:123", ref: "x", want: "urn:x",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := joinURIReference(tc.base, tc.ref); got != tc.want {
				t.Errorf("join(%q,%q) = %q, want %q", tc.base, tc.ref, got, tc.want)
			}
		})
	}
}

func TestTSACovSplitURIPathNonAuthority(t *testing.T) {
	// A scheme with no "//" authority splits into the scheme prefix and the remaining opaque
	// path.
	prefix, path := splitURIPath("urn:isbn:0")
	if prefix != "urn:" || path != "isbn:0" {
		t.Errorf("splitURIPath(urn:isbn:0) = (%q,%q), want (urn:, isbn:0)", prefix, path)
	}
}

func TestTSACovRemoveDotSegmentsEmpty(t *testing.T) {
	// The empty path is a fixed point of the dot-segment removal (no panic, returns "").
	if got := removeDotSegmentsMod(""); got != "" {
		t.Errorf("removeDotSegmentsMod(\"\") = %q, want \"\"", got)
	}
}

func TestTSACovXMLBaseAbsoluteRefReplacesViaCanonicalize(t *testing.T) {
	// End-to-end: an apex xml:base that is absolute replaces the relative ancestor base under
	// V11 (drives joinURIReference's hasScheme(ref) branch through the public API).
	doc := parse(t, `<a xml:base="rel/dir/"><d xml:base="http://abs/x">t</d></a>`)
	d := doc.Root().ChildElements()[0]
	got, err := Canonicalize(Options{Version: V11}, d)
	if err != nil {
		t.Fatal(err)
	}
	if want := `<d xml:base="http://abs/x">t</d>`; string(got) != want {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
}
