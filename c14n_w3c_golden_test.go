package xmldsig

import (
	"os"
	"path/filepath"
	"testing"
)

// TestC14NW3CGoldenVectors pins the library's canonicalization against frozen,
// reference-implementation-validated (xmllint) golden bytes for the canonical W3C Canonical XML 1.0
// §3.3 example (testdata/w3c-c14n-3.3.xml): namespace-axis-before-attribute-axis ordering,
// namespaces sorted by prefix, attributes sorted by (namespace URI, local), empty-element expansion,
// superfluous-namespace handling, and xmlns="" undeclaration.
//
// This complements TestC14NDifferentialVsXmllint in two ways: the goldens are frozen, so they run
// even where xmllint is absent (the differential test t.Skips), and they pin the inclusive-vs-
// exclusive difference on the SAME input — C14N 1.0/1.1 keep e6's superfluous xmlns:a, while
// Exclusive C14N drops it (the visibly-utilized rule), the whole reason the two algorithms exist.
func TestC14NW3CGoldenVectors(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	doc, err := Parse(read("w3c-c14n-3.3.xml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		alg    AlgorithmID
		golden string
	}{
		{AlgC14N10, "w3c-c14n-3.3.c14n10"},
		{AlgC14N11, "w3c-c14n-3.3.c14n10"}, // identical to 1.0 for this DTD-free input
		{AlgExcC14N, "w3c-c14n-3.3.exc"},
	} {
		c, err := NewCanonicalizer(tc.alg)
		if err != nil {
			t.Fatal(err)
		}
		got, err := c.Canonicalize(doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		if want := read(tc.golden); string(got) != string(want) {
			t.Errorf("%s: canonical output != W3C golden %s:\n got  %q\n want %q", tc.alg, tc.golden, got, want)
		}
	}
}
