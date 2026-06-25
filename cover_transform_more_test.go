package xmldsig

import (
	"testing"

	"github.com/beevik/etree"
)

// TestTfcovAncestorSignatureNoAncestor drives the nil-return branch of ancestorSignature: an
// element with no ds:Signature on its ancestor chain must yield nil. The positive case (an
// element inside a Signature) is already covered by the enveloped-signature transform tests;
// the uncovered branch is the loop running to exhaustion and returning nil.
func TestTfcovAncestorSignatureNoAncestor(t *testing.T) {
	doc := parseDoc(t, `<doc><inner><leaf/></inner></doc>`)
	leaf := doc.Etree().Root().FindElement("inner/leaf")
	if leaf == nil {
		t.Fatal("setup: leaf element not found")
	}
	// No ds:Signature anywhere on the chain leaf->inner->doc, so this must be nil.
	if got := ancestorSignature(leaf); got != nil {
		t.Errorf("ancestorSignature on a chain with no Signature = %v, want nil", got.Tag)
	}

	// A standalone (parentless) element is also a no-ancestor case.
	orphan := etree.NewElement("Transform")
	if got := ancestorSignature(orphan); got != nil {
		t.Errorf("ancestorSignature on a parentless element = %v, want nil", got.Tag)
	}

	// Positive control: a properly-namespaced ds:Signature ancestor IS found, so the negative
	// result above is not a false negative from a broken matcher.
	sigDoc := parseDoc(t, `<ds:Signature xmlns:ds="`+NamespaceDS+`"><ds:Object><x/></ds:Object></ds:Signature>`)
	x := sigDoc.Etree().Root().FindElement("Object/x")
	if x == nil {
		t.Fatal("setup: nested x element not found")
	}
	if got := ancestorSignature(x); got == nil || !nsLocal(got, NamespaceDS, elemSignature) {
		t.Errorf("ancestorSignature must find the ds:Signature ancestor, got %v", got)
	}
}

// TestTfcovTransformEnvelopedNotWithinSignature drives transformEnveloped's sig==nil rejection:
// an enveloped-signature transform element that is NOT located inside any ds:Signature must be
// refused (fail-closed), never silently passing the node-set through unchanged. Accepting it
// would let an attacker strip a different subtree (or nothing) than the signature being verified.
func TestTfcovTransformEnvelopedNotWithinSignature(t *testing.T) {
	doc := parseDoc(t, `<doc><a>x</a></doc>`)
	in := nodeData(&nodeSet{doc: doc.Etree(), apex: doc.Etree().Root()})

	// Transform element sitting outside any Signature.
	transformEl := etree.NewElement("Transform")

	out, err := transformEnveloped(in, transformEl)
	if err == nil {
		t.Fatalf("transformEnveloped with no Signature ancestor must error, got out=%v", out)
	}
	if out != nil {
		t.Errorf("transformEnveloped error path must return nil dataObject, got %v", out)
	}
}

// TestTfcovTransformCanonicalizeError drives transformCanonicalize's error-propagation branch:
// when the underlying canonicalizeNodeSet fails (here, a whole-document node-set whose document
// has no root element), the error must be surfaced and no octets returned. A canonicalization
// failure being swallowed would let an empty/garbage digest input pass downstream.
func TestTfcovTransformCanonicalizeError(t *testing.T) {
	// A whole-document node-set (apex nil) over an empty document => CanonicalizeDocument
	// returns "document has no root element".
	empty := etree.NewDocument()
	in := nodeData(&nodeSet{doc: empty, apex: nil})

	out, err := transformCanonicalize(in, AlgC14N11, nil)
	if err == nil {
		t.Fatalf("transformCanonicalize over a rootless document must error, got out=%v", out)
	}
	if out != nil {
		t.Errorf("transformCanonicalize error path must return nil dataObject, got %v", out)
	}
}

// TestTfcovStringValue drives the uncovered branches of nodeSet.stringValue: the excluded-subtree
// skip, the whole-document (apex nil) walk over the root, and the rootless-document empty result.
func TestTfcovStringValue(t *testing.T) {
	doc := parseDoc(t, `<r>a<keep>b</keep><drop>c<deep>d</deep></drop>e</r>`)
	root := doc.Etree().Root()
	dropEl := root.FindElement("drop")
	if dropEl == nil {
		t.Fatal("setup: drop element not found")
	}

	cases := []struct {
		name string
		ns   *nodeSet
		want string
	}{
		{
			// apex set, nothing excluded: full concatenation in document order.
			name: "apex no exclusion",
			ns:   &nodeSet{doc: doc.Etree(), apex: root},
			want: "abcde",
		},
		{
			// apex set, the <drop> subtree (incl. its <deep> text) excluded: "c" and "d" vanish.
			name: "apex excluded subtree",
			ns:   &nodeSet{doc: doc.Etree(), apex: root, excluded: map[*etree.Element]bool{dropEl: true}},
			want: "abe",
		},
		{
			// apex nil => walk the document root: same full text as the apex-root case.
			name: "whole document apex nil",
			ns:   &nodeSet{doc: doc.Etree(), apex: nil},
			want: "abcde",
		},
		{
			// apex nil over a rootless document => empty string (root == nil branch, no walk).
			name: "rootless document",
			ns:   &nodeSet{doc: etree.NewDocument(), apex: nil},
			want: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.ns.stringValue(); got != tc.want {
				t.Errorf("stringValue() = %q, want %q", got, tc.want)
			}
		})
	}
}
