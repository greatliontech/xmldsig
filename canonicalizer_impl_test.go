package xmldsig

import (
	"errors"
	"testing"

	"github.com/beevik/etree"

	"github.com/greatliontech/xmldsig/internal/c14n"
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
	got, err := c.Canonicalize(doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if want := `<e a="1" z="2"></e>`; string(got) != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestCanonicalizeAttributeValueNormalization is the end-to-end proof that parsing through
// xmltree.Parse makes canonical output conform to XML §3.3.3 + canonicalization.md §4:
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
		got, err := c.Canonicalize(doc.Root())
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
	got, err := c.Canonicalize(doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if want := `<e a="1" z="2"></e>`; string(got) != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestCanonicalizerUnimplementedVariantsErrorClearly(t *testing.T) {
	// The factory recognizes all six URIs, but the exclusive engine lands in chunk 4; until
	// then it must error explicitly, never produce wrong octets.
	doc := etree.NewDocument()
	_ = doc.ReadFromString(`<a/>`)
	for _, id := range []AlgorithmID{AlgExcC14N, AlgExcC14NWithComments} {
		c, err := NewCanonicalizer(id)
		if err != nil {
			t.Fatalf("NewCanonicalizer(%q): %v", id, err)
		}
		if _, err := c.Canonicalize(doc.Root()); !errors.Is(err, c14n.ErrUnsupported) {
			t.Errorf("%q: got %v, want ErrUnsupported", id, err)
		}
	}
}
