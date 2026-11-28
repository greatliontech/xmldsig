package xmltree

import (
	"errors"
	"strings"
	"testing"

	"github.com/beevik/etree"
)

func TestNormalizeAttributeWhitespace(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"literal tab in attr -> space", "<a x=\"p\tq\"/>", `<a x="p q"/>`},
		{"literal newline in attr -> space", "<a x=\"p\nq\"/>", `<a x="p q"/>`},
		{"literal CR in attr -> space", "<a x=\"p\rq\"/>", `<a x="p q"/>`},
		{"CR-LF in attr -> single space", "<a x=\"p\r\nq\"/>", `<a x="p q"/>`},
		{"two literal tabs -> two spaces (CDATA attrs do not collapse runs)", "<a x=\"p\t\tq\"/>", `<a x="p  q"/>`},
		{"char-ref tab preserved", `<a x="p&#x9;q"/>`, `<a x="p&#x9;q"/>`},
		{"char-ref newline preserved", `<a x="p&#xA;q"/>`, `<a x="p&#xA;q"/>`},
		{"entity ref preserved", `<a x="p&amp;q"/>`, `<a x="p&amp;q"/>`},
		{"single-quoted value normalized", "<a x='p\tq'/>", "<a x='p q'/>"},
		{"multiple attrs each normalized", "<a x=\"p\tq\" y=\"r\ns\"/>", `<a x="p q" y="r s"/>`},
		{"gt inside attr value kept, tag not terminated early", "<a x=\"p>q\tr\"/>", `<a x="p>q r"/>`},
		{"text content whitespace untouched", "<a>p\tq\nr</a>", "<a>p\tq\nr</a>"},
		{"comment content untouched", "<a><!--p\tq--></a>", "<a><!--p\tq--></a>"},
		{"CDATA content untouched", "<a><![CDATA[p\tq]]></a>", "<a><![CDATA[p\tq]]></a>"},
		{"PI content untouched", "<a><?pi p\tq?></a>", "<a><?pi p\tq?></a>"},
		{"xml declaration untouched", "<?xml version=\"1.0\"?><a/>", "<?xml version=\"1.0\"?><a/>"},
		{"attr value containing CDATA-like text", "<a x=\"a]]>b\tc\"/>", `<a x="a]]>b c"/>`},
		{"namespace decl value normalized", "<a xmlns=\"urn:x\ty\"/>", `<a xmlns="urn:x y"/>`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, hasDirective := normalizeAttributeWhitespace([]byte(tc.in))
			if hasDirective {
				t.Fatalf("unexpected directive flag for %q", tc.in)
			}
			if got := string(out); got != tc.want {
				t.Errorf("\n in   %q\n got  %q\n want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestParseRejectsDirectives(t *testing.T) {
	// DTDs/markup declarations are rejected: they are an XXE/entity-expansion surface, are
	// omitted by canonicalization, and never appear in conformant XML-DSig documents.
	// Comments, CDATA, and PIs are NOT directives and must still parse.
	directives := []string{
		"<!DOCTYPE doc><a/>",
		"<!DOCTYPE doc [<!ENTITY e \"v\">]><a/>",
		"<!DOCTYPE d [<!--it's-->]><d a=\"x\ty\"/>", // the prior corruption repro
		"<!ENTITY foo \"bar\"><a/>",
		"<!\"><A A=\"\t\"/>", // the malformed directive the fuzzer found
	}
	for _, in := range directives {
		if _, dir := normalizeAttributeWhitespace([]byte(in)); !dir {
			t.Errorf("normalize %q: hasDirective=false, want true", in)
		}
		if _, err := ParseString(in); !errors.Is(err, ErrDirectiveNotAllowed) {
			t.Errorf("ParseString(%q): err=%v, want ErrDirectiveNotAllowed", in, err)
		}
	}

	// With AllowDTD, a DOCTYPE that does not reference DTD-defined entities parses.
	if _, err := ParseString("<!DOCTYPE doc><doc a=\"x\"/>", AllowDTD()); err != nil {
		t.Errorf("AllowDTD should accept a plain DOCTYPE: %v", err)
	}
	for _, in := range []string{
		"<a x=\"y\tz\"/>",
		"<!-- comment --><a/>",
		"<a><![CDATA[<not a directive>]]></a>",
		"<?pi data?><a/>",
	} {
		if _, err := ParseString(in); err != nil {
			t.Errorf("ParseString(%q): unexpected err %v", in, err)
		}
	}
}

func TestParseRejectsDuplicateAttributes(t *testing.T) {
	// docs/specs/security.md §5 (INV-DUP-ATTR): duplicate attributes and duplicate namespace
	// declarations violate XML 1.0 §3.1 WFC: Unique Att Spec and XML Namespaces §6.3, and must
	// be rejected at the parse boundary rather than creating first-wins vs last-wins parser
	// differentials or non-well-formed canonical XML.
	duplicates := []struct {
		name string
		src  string
	}{
		{"duplicate unprefixed Id", `<a Id="real" Id="evil"/>`},
		{"duplicate unprefixed attr on child", `<root><a x="1" x="2"/></root>`},
		{"duplicate default xmlns", `<a xmlns="urn:one" xmlns="urn:two"/>`},
		{"duplicate prefixed xmlns", `<a xmlns:p="urn:one" xmlns:p="urn:two"/>`},
		{"duplicate prefixed attr same prefix", `<a xmlns:p="urn:p" p:k="1" p:k="2"/>`},
		{"duplicate unbound prefixed attr", `<a p:k="1" p:k="2"/>`},
		{"duplicate expanded attr local prefixes", `<a xmlns:p1="urn:same" xmlns:p2="urn:same" p1:k="1" p2:k="2"/>`},
		{"duplicate expanded attr inherited prefix", `<root xmlns:p1="urn:same"><a xmlns:p2="urn:same" p1:k="1" p2:k="2"/></root>`},
		{"duplicate expanded attr inherited and local prefix", `<root xmlns:p1="urn:same"><child><a xmlns:p2="urn:same" p1:k="1" p2:k="2"/></child></root>`},
		{"large attribute list with duplicate", `<a a1="1" a2="2" a3="3" a4="4" a5="5" a6="6" a7="7" a8="8" a9="9" a2="dup"/>`},
		{"large attribute list with expanded duplicate", `<a xmlns:p1="urn:s" xmlns:p2="urn:s" a1="1" a2="2" a3="3" a4="4" a5="5" a6="6" a7="7" p1:k="1" p2:k="2"/>`},
	}
	for _, tc := range duplicates {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseString(tc.src); !errors.Is(err, ErrDuplicateAttribute) {
				t.Fatalf("ParseString(%q): got %v, want ErrDuplicateAttribute", tc.src, err)
			}
		})
	}

	// Distinct attributes — including an unprefixed attribute alongside a prefixed attribute in the
	// default namespace (XML Namespaces §6.3: unprefixed attributes are in no namespace) — are valid.
	valid := []string{
		`<a xmlns="urn:same" xmlns:p="urn:same" k="unprefixed" p:k="prefixed"/>`,
		`<a xmlns:p1="urn:one" xmlns:p2="urn:two" p1:k="1" p2:k="2"><child x="ok"/></a>`,
		`<a xmlns:p1="urn:same"><child xmlns:p1="urn:other" xmlns:p2="urn:same" p1:k="1" p2:k="2"/></a>`,
		`<a a1="1" a2="2" a3="3" a4="4" a5="5" a6="6" a7="7" a8="8" a9="9" a10="10"><b/></a>`,
	}
	for _, src := range valid {
		if _, err := ParseString(src); err != nil {
			t.Errorf("ParseString(%q): unexpected error %v", src, err)
		}
	}
}

// FuzzNormalizePreservesStructure is the safety net for the raw-byte scanner: for any input
// that parses, the normalized form must still parse and yield an identical tree except that
// attribute values may differ by whitespace normalization. This catches any scanner bug that
// would drop, add, or relocate non-whitespace bytes or corrupt non-attribute regions.
func FuzzNormalizePreservesStructure(f *testing.F) {
	seeds := []string{
		`<a x="1" y="2"><b/></a>`,
		"<a x=\"p\tq\">text\n</a>",
		`<a:b xmlns:a="urn:a" a:c="d">x</a:b>`,
		"<!-- c --><?pi d?><a><![CDATA[<>&]]></a>",
		`<a x="p&#x9;q&amp;r"/>`,
		"<!DOCTYPE doc><a/>",
		"<!DOCTYPE d [<!--it's-->]><d a=\"x\ty\"/>",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		normBytes, hasDirective := normalizeAttributeWhitespace([]byte(src))
		if hasDirective {
			return // directives are rejected by Parse; not in scope for the transform invariant
		}
		orig := etree.NewDocument()
		if err := orig.ReadFromString(src); err != nil {
			return // only well-formed inputs are in scope
		}
		norm := etree.NewDocument()
		if err := norm.ReadFromString(string(normBytes)); err != nil {
			t.Fatalf("normalized form no longer parses: %v\nsrc=%q", err, src)
		}
		assertSameStructure(t, &orig.Element, &norm.Element, src)

		// Missed-normalization arm: with no references anywhere in the source, every
		// attribute value's whitespace is literal and must have collapsed to spaces, so no
		// parsed attribute value may contain a literal tab/newline/carriage-return.
		if !strings.ContainsRune(src, '&') {
			assertNoLiteralWSInAttrs(t, &norm.Element, src)
		}
	})
}

// collapseWS maps every whitespace byte to a space so two attribute values that differ only
// by whitespace normalization compare equal.
func collapseWS(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c == '\t' || c == '\n' || c == '\r' {
			b[i] = ' '
		}
	}
	return string(b)
}

// assertNoLiteralWSInAttrs fails if any attribute value in the tree contains a literal tab,
// newline, or carriage return — used only when the source has no references, so any such
// character signals attribute-value normalization that was wrongly skipped.
func assertNoLiteralWSInAttrs(t *testing.T, el *etree.Element, src string) {
	t.Helper()
	for _, a := range el.Attr {
		if strings.ContainsAny(a.Value, "\t\n\r") {
			t.Fatalf("attr %s value retains literal whitespace %q (missed normalization)\nsrc=%q", a.Key, a.Value, src)
		}
	}
	for _, c := range el.ChildElements() {
		assertNoLiteralWSInAttrs(t, c, src)
	}
}

func assertSameStructure(t *testing.T, a, b *etree.Element, src string) {
	t.Helper()
	if a.Space != b.Space || a.Tag != b.Tag {
		t.Fatalf("element name differs: %s:%s vs %s:%s\nsrc=%q", a.Space, a.Tag, b.Space, b.Tag, src)
	}
	if len(a.Attr) != len(b.Attr) {
		t.Fatalf("attr count differs on <%s>: %d vs %d\nsrc=%q", a.Tag, len(a.Attr), len(b.Attr), src)
	}
	for i := range a.Attr {
		aa, ba := a.Attr[i], b.Attr[i]
		if aa.Space != ba.Space || aa.Key != ba.Key {
			t.Fatalf("attr name differs: %s:%s vs %s:%s\nsrc=%q", aa.Space, aa.Key, ba.Space, ba.Key, src)
		}
		if collapseWS(aa.Value) != collapseWS(ba.Value) {
			t.Fatalf("attr %s value differs beyond whitespace: %q vs %q\nsrc=%q", aa.Key, aa.Value, ba.Value, src)
		}
	}
	ac, bc := a.Child, b.Child
	if len(ac) != len(bc) {
		t.Fatalf("child count differs on <%s>: %d vs %d\nsrc=%q", a.Tag, len(ac), len(bc), src)
	}
	for i := range ac {
		switch at := ac[i].(type) {
		case *etree.Element:
			bt, ok := bc[i].(*etree.Element)
			if !ok {
				t.Fatalf("child %d type differs\nsrc=%q", i, src)
			}
			assertSameStructure(t, at, bt, src)
		case *etree.CharData:
			bt, ok := bc[i].(*etree.CharData)
			if !ok || at.Data != bt.Data {
				t.Fatalf("text child %d differs: %q vs %v\nsrc=%q", i, at.Data, bc[i], src)
			}
		case *etree.Comment:
			bt, ok := bc[i].(*etree.Comment)
			if !ok || at.Data != bt.Data {
				t.Fatalf("comment child %d differs\nsrc=%q", i, src)
			}
		case *etree.ProcInst:
			bt, ok := bc[i].(*etree.ProcInst)
			if !ok || at.Target != bt.Target || at.Inst != bt.Inst {
				t.Fatalf("PI child %d differs\nsrc=%q", i, src)
			}
		}
	}
}
