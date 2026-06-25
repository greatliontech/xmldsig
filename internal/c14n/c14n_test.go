package c14n

import (
	"errors"
	"testing"

	"github.com/beevik/etree"
)

func parse(t *testing.T, src string) *etree.Document {
	t.Helper()
	d := etree.NewDocument()
	if err := d.ReadFromString(src); err != nil {
		t.Fatalf("parse: %v", err)
	}
	return d
}

// --- Whole-document canonicalization (W3C Canonical XML 1.0 §3.1) ---

const w3c31Input = `<?xml version="1.0"?>

<?xml-stylesheet   href="doc.xsl"
   type="text/xsl"   ?>

<!DOCTYPE doc SYSTEM "doc.dtd">

<doc>Hello, world!<!-- Comment 1 --></doc>

<?pi-without-data     ?>

<!-- Comment 2 -->

<!-- Comment 3 -->`

func TestCanonicalizeDocumentW3C31(t *testing.T) {
	doc := parse(t, w3c31Input)

	const wantNoComments = "<?xml-stylesheet href=\"doc.xsl\"\n   type=\"text/xsl\"   ?>\n" +
		"<doc>Hello, world!</doc>\n" +
		"<?pi-without-data?>"
	got, err := CanonicalizeDocument(Options{Version: V10}, doc)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != wantNoComments {
		t.Errorf("omit-comments:\n got %q\nwant %q", got, wantNoComments)
	}

	const wantComments = "<?xml-stylesheet href=\"doc.xsl\"\n   type=\"text/xsl\"   ?>\n" +
		"<doc>Hello, world!<!-- Comment 1 --></doc>\n" +
		"<?pi-without-data?>\n" +
		"<!-- Comment 2 -->\n" +
		"<!-- Comment 3 -->"
	got, err = CanonicalizeDocument(Options{Version: V10, WithComments: true}, doc)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != wantComments {
		t.Errorf("with-comments:\n got %q\nwant %q", got, wantComments)
	}
}

// --- Element/fragment canonicalization (the cases that matter for XML-DSig) ---

func TestCanonicalizeElement(t *testing.T) {
	cases := []struct {
		name string
		src  string // the document; the root element is canonicalized
		want string
	}{
		{
			name: "empty element expanded and attributes sorted",
			src:  `<e xmlns="urn:d" z="26" a="1" m="13"/>`,
			want: `<e xmlns="urn:d" a="1" m="13" z="26"></e>`,
		},
		{
			name: "namespace decls sort by prefix, attrs by (uri,local)",
			src:  `<e xmlns:b="urn:b" xmlns:a="urn:a" b:y="1" a:x="2" p="3"/>`,
			want: `<e xmlns:a="urn:a" xmlns:b="urn:b" p="3" a:x="2" b:y="1"></e>`,
		},
		{
			name: "text escaping of & < >",
			src:  `<e>a &lt; b &amp; c &gt; d</e>`,
			want: `<e>a &lt; b &amp; c &gt; d</e>`,
		},
		{
			name: "carriage-return character reference escaped in text",
			src:  `<e>line&#xD;break</e>`,
			want: `<e>line&#xD;break</e>`,
		},
		{
			name: "attribute-value escaping",
			src:  `<e a="x&quot;y&amp;z&#x9;&#xA;&#xD;"/>`,
			want: `<e a="x&quot;y&amp;z&#x9;&#xA;&#xD;"></e>`,
		},
		{
			name: "superfluous default-namespace redeclaration omitted",
			src:  `<a xmlns="urn:x"><b xmlns="urn:x"><c/></b></a>`,
			want: `<a xmlns="urn:x"><b><c></c></b></a>`,
		},
		{
			name: "superfluous prefixed-namespace redeclaration omitted",
			src:  `<a xmlns:p="urn:p"><b xmlns:p="urn:p"><p:c/></b></a>`,
			want: `<a xmlns:p="urn:p"><b><p:c></p:c></b></a>`,
		},
		{
			name: "prefixed-namespace redeclaration with new value emitted",
			src:  `<a xmlns:p="urn:p"><p:b xmlns:p="urn:q"><p:c/></p:b></a>`,
			want: `<a xmlns:p="urn:p"><p:b xmlns:p="urn:q"><p:c></p:c></p:b></a>`,
		},
		{
			name: "default-namespace undeclaration emitted",
			src:  `<a xmlns="urn:x"><b xmlns=""><c/></b></a>`,
			want: `<a xmlns="urn:x"><b xmlns=""><c></c></b></a>`,
		},
		{
			name: "whitespace-only text preserved",
			src:  "<a>  <b></b>  </a>",
			want: "<a>  <b></b>  </a>",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := parse(t, tc.src)
			got, err := Canonicalize(Options{Version: V10}, doc.Root())
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Errorf("\n got %q\nwant %q", got, tc.want)
			}
		})
	}
}

// firstChildElement returns the n-th descendant by walking the first element child each
// level — used to obtain a fragment apex whose ancestors are out of the node-set.
func TestCanonicalizeFragmentInheritsContext(t *testing.T) {
	// Canonicalizing the inner element as a fragment must render the namespace and (under
	// 1.0) xml:* context in scope from its out-of-set ancestors onto the apex.
	doc := parse(t, `<root xmlns:p="urn:p" xml:lang="en"><p:child><p:gc>hi</p:gc></p:child></root>`)
	child := doc.Root().ChildElements()[0] // p:child
	got, err := Canonicalize(Options{Version: V10}, child)
	if err != nil {
		t.Fatal(err)
	}
	const want = `<p:child xmlns:p="urn:p" xml:lang="en"><p:gc>hi</p:gc></p:child>`
	if string(got) != want {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
}

func TestCanonicalizeFragmentApexNoSpuriousDefaultUndeclaration(t *testing.T) {
	// Canonical XML 1.0 §3.7: xmlns="" is emitted only when the nearest ancestor of the
	// element *in the node-set* has a (non-empty) default namespace node. When the apex's
	// ancestors are all out of the node-set (the common XML-DSig #id-fragment case), there
	// is no in-set ancestor, so a fragment apex carrying xmlns="" emits NO undeclaration —
	// the apex is simply in no namespace. (The §3.7 topology where an in-set ancestor does
	// hold a default, so xmlns="" *is* emitted on a deeper element, needs the node-set
	// predicate and lands with the XPath-subset transforms in chunk 18.)
	doc := parse(t, `<a xmlns="urn:x"><b xmlns=""><c/></b></a>`)
	b := doc.Root().ChildElements()[0]
	got, err := Canonicalize(Options{Version: V10}, b)
	if err != nil {
		t.Fatal(err)
	}
	const want = `<b><c></c></b>`
	if string(got) != want {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
}

func TestCanonicalizeDeterministic(t *testing.T) {
	// INV-C14N-DETERMINISM: identical input + algorithm ⇒ byte-identical output, including
	// across attribute/namespace orderings whose Go map iteration is randomized.
	doc := parse(t, `<r xmlns:z="urn:z" xmlns:a="urn:a" z:q="1" a:p="2" m="3" b="4">x</r>`)
	first, err := Canonicalize(Options{Version: V10}, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	for i := range 50 {
		got, err := Canonicalize(Options{Version: V10}, parse(t, `<r xmlns:z="urn:z" xmlns:a="urn:a" z:q="1" a:p="2" m="3" b="4">x</r>`).Root())
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(first) {
			t.Fatalf("non-deterministic output on run %d:\n got %q\nfirst %q", i, got, first)
		}
	}
}

func TestUnknownVersionRejected(t *testing.T) {
	doc := parse(t, `<a/>`)
	if _, err := Canonicalize(Options{Version: Version(99)}, doc.Root()); !errors.Is(err, ErrUnsupported) {
		t.Errorf("unknown version: got %v, want ErrUnsupported", err)
	}
}

func TestCanonicalizeRejectsRelativeNamespaceURI(t *testing.T) {
	doc := parse(t, `<a xmlns:p="relative"><p:b/></a>`)
	for _, version := range []Version{V10, V11} {
		if _, err := Canonicalize(Options{Version: version}, doc.Root()); !errors.Is(err, ErrRelativeNamespaceURI) {
			t.Fatalf("version %d relative namespace URI got %v, want ErrRelativeNamespaceURI", version, err)
		}
	}
}
