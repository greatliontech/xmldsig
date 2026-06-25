package xmldsig

import (
	"testing"

	"github.com/beevik/etree"

	"github.com/greatliontech/xmldsig/internal/xmltree"
)

func TestNewCanonicalizerRecognizesAllMethods(t *testing.T) {
	for _, id := range []AlgorithmID{
		AlgC14N10, AlgC14N10WithComments,
		AlgC14N11, AlgC14N11WithComments,
		AlgExcC14N, AlgExcC14NWithComments,
	} {
		c, err := NewCanonicalizer(id)
		if err != nil {
			t.Fatalf("NewCanonicalizer(%q): %v", id, err)
		}
		if c.Algorithm() != id {
			t.Errorf("Algorithm() = %q, want %q", c.Algorithm(), id)
		}
	}
	if _, err := NewCanonicalizer(AlgSHA256); err == nil {
		t.Error("NewCanonicalizer accepted a non-canonicalization algorithm")
	}
}

func TestCanonicalizerC14N10RoundTrips(t *testing.T) {
	c, err := NewCanonicalizer(AlgC14N10)
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromString(`<e z="2" a="1"/>`); err != nil {
		t.Fatal(err)
	}
	got, err := c.Canonicalize(wrapEl(doc.Root()))
	if err != nil {
		t.Fatal(err)
	}
	if want := `<e a="1" z="2"></e>`; string(got) != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestCanonicalizeAttributeValueNormalization is the end-to-end proof that parsing through
// xmltree.Parse makes canonical output conform to XML §3.3.3 + Canonical XML 1.0 §3.4:
// literal whitespace in an attribute value becomes a single space, while a character
// reference to the same whitespace is preserved and escaped.
func TestCanonicalizeAttributeValueNormalization(t *testing.T) {
	c, err := NewCanonicalizer(AlgC14N10)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct{ in, want string }{
		{"<a x=\"p\tq\"/>", `<a x="p q"></a>`},      // literal tab -> space
		{"<a x=\"p\r\nq\"/>", `<a x="p q"></a>`},    // CR-LF -> single space
		{`<a x="p&#x9;q"/>`, `<a x="p&#x9;q"></a>`}, // char-ref tab preserved+escaped
		{`<a x="p&#xA;q"/>`, `<a x="p&#xA;q"></a>`}, // char-ref LF preserved+escaped
	}
	for _, tc := range cases {
		doc, err := xmltree.ParseString(tc.in)
		if err != nil {
			t.Fatalf("parse %q: %v", tc.in, err)
		}
		got, err := c.Canonicalize(wrapEl(doc.Root()))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != tc.want {
			t.Errorf("in %q:\n got %q\nwant %q", tc.in, got, tc.want)
		}
	}
}

func TestCanonicalizerC14N11Works(t *testing.T) {
	c, err := NewCanonicalizer(AlgC14N11)
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromString(`<e z="2" a="1"/>`); err != nil {
		t.Fatal(err)
	}
	got, err := c.Canonicalize(wrapEl(doc.Root()))
	if err != nil {
		t.Fatal(err)
	}
	if want := `<e a="1" z="2"></e>`; string(got) != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestCanonicalizerExclusiveWithPrefixList(t *testing.T) {
	// The exclusive canonicalizer drops unused namespaces; a PrefixList forces a prefix to
	// be rendered inclusively.
	c, err := NewCanonicalizer(AlgExcC14N, "c")
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromString(`<root xmlns:p="urn:p" xmlns:c="urn:c"><a>x</a></root>`); err != nil {
		t.Fatal(err)
	}
	a := doc.Root().ChildElements()[0]
	got, err := c.Canonicalize(wrapEl(a))
	if err != nil {
		t.Fatal(err)
	}
	if want := `<a xmlns:c="urn:c">x</a>`; string(got) != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
