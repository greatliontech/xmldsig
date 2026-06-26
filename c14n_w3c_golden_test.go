package xmldsig

import (
	"os"
	"path/filepath"
	"testing"
)

// TestC14NW3CGoldenVectors pins the library's canonicalization against frozen,
// reference-implementation-validated (xmllint) golden bytes for the canonical W3C Canonical XML 1.0
// §3 examples (the DTD-free subset — the §3.4 normNames/normId and §3.5 entity cases rely on DTD
// ATTLIST types/entities encoding/xml does not process; see AllowDTD):
//
//   - §3.2 Whitespace in Document Content — content whitespace is preserved (not normalized).
//   - §3.3 Start and End Tags — namespace-axis-before-attribute-axis ordering, namespaces sorted by
//     prefix, attributes sorted by (namespace URI, local), empty-element expansion, superfluous-
//     namespace handling, xmlns="" undeclaration. Also pins the inclusive-vs-exclusive difference:
//     C14N 1.0/1.1 keep e6's superfluous xmlns:a, Exclusive C14N drops it (visibly-utilized rule).
//   - §3.4 Character Modifications and Character References — text vs attribute escaping (> escaped in
//     text, not attributes; " escaped in attributes), CDATA→text, a CR char ref survives as &#xD;
//     while an LF char ref becomes literal, attribute-value whitespace normalization. (A c14n-bypass
//     surface: wrong escaping makes a verifier digest different octets than the signer intended.)
//   - §3.6 UTF-8 Encoding — numeric character references to non-markup characters become their UTF-8
//     octets.
//
// This complements TestC14NDifferentialVsXmllint: the goldens are frozen, so they run even where
// xmllint is absent (the differential test t.Skips), and they pin specific named W3C examples and the
// inclusive-vs-exclusive difference (the differential test does inclusive c14n only).
func TestC14NW3CGoldenVectors(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// exc == "" means Exclusive C14N produces the same output as inclusive for this input (no
	// namespace axis to differ on).
	vectors := []struct {
		name        string
		input       string
		c14n10, exc string
	}{
		{"§3.2 whitespace", "w3c-c14n-3.2.xml", "w3c-c14n-3.2.c14n10", ""},
		{"§3.3 tags-attrs-namespaces", "w3c-c14n-3.3.xml", "w3c-c14n-3.3.c14n10", "w3c-c14n-3.3.exc"},
		{"§3.4 escaping-char-refs", "w3c-c14n-3.4.xml", "w3c-c14n-3.4.c14n10", ""},
		{"§3.6 utf8-encoding", "w3c-c14n-3.6.xml", "w3c-c14n-3.6.c14n10", ""},
	}
	for _, v := range vectors {
		t.Run(v.name, func(t *testing.T) {
			doc, err := Parse(read(v.input))
			if err != nil {
				t.Fatal(err)
			}
			excGolden := v.exc
			if excGolden == "" {
				excGolden = v.c14n10
			}
			for _, c := range []struct {
				alg    AlgorithmID
				golden string
			}{
				{AlgC14N10, v.c14n10},
				{AlgC14N11, v.c14n10}, // identical to 1.0 for these DTD-free inputs
				{AlgExcC14N, excGolden},
			} {
				canon, err := NewCanonicalizer(c.alg)
				if err != nil {
					t.Fatal(err)
				}
				got, err := canon.Canonicalize(doc.Root())
				if err != nil {
					t.Fatal(err)
				}
				if want := read(c.golden); string(got) != string(want) {
					t.Errorf("%s %s: canonical output != W3C golden %s:\n got  %q\n want %q", v.name, c.alg, c.golden, got, want)
				}
			}
		})
	}
}
