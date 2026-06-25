package xmldsig

import (
	"crypto"
	"testing"

	"github.com/beevik/etree"
)

// signcovNonSignerKey is a crypto.PrivateKey that deliberately does NOT implement
// crypto.Signer, so publicKeyOf must take its fall-through and return nil.
type signcovNonSignerKey struct{}

// signcovInclusiveNS returns the ec:InclusiveNamespaces child of parent, or nil.
func signcovInclusiveNS(parent *etree.Element) *etree.Element {
	return childElem(parent, namespaceExcC14N, elemInclusiveNamespaces)
}

// TestSignCovAddInclusiveNamespaces exercises every branch of addInclusiveNamespaces:
// it must emit <ec:InclusiveNamespaces PrefixList="…"> only when the canonicalization is
// exclusive c14n (with or without comments) AND the prefix list is non-empty; otherwise
// it must emit nothing.
func TestSignCovAddInclusiveNamespaces(t *testing.T) {
	cases := []struct {
		name     string
		alg      AlgorithmID
		prefixes []string
		wantPL   string // expected PrefixList attribute when an element is emitted
		wantEmit bool
	}{
		{"exc-c14n with one prefix", AlgExcC14N, []string{"p"}, "p", true},
		{"exc-c14n with multiple prefixes", AlgExcC14N, []string{"p", "q", "r"}, "p q r", true},
		{"exc-c14n-with-comments with prefixes", AlgExcC14NWithComments, []string{"a", "b"}, "a b", true},
		{"exc-c14n with empty prefix list emits nothing", AlgExcC14N, nil, "", false},
		{"exc-c14n with zero-length slice emits nothing", AlgExcC14N, []string{}, "", false},
		{"inclusive c14n 1.1 with prefixes emits nothing", AlgC14N11, []string{"p", "q"}, "", false},
		{"inclusive c14n 1.0 with prefixes emits nothing", AlgC14N10, []string{"p"}, "", false},
		{"inclusive c14n with no prefixes emits nothing", AlgC14N11, nil, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			parent := etree.NewElement("ds:Transform")
			addInclusiveNamespaces(parent, tc.alg, tc.prefixes)

			in := signcovInclusiveNS(parent)
			if !tc.wantEmit {
				if in != nil {
					t.Fatalf("expected no InclusiveNamespaces element, got one with PrefixList=%q",
						in.SelectAttrValue(attrPrefixList, ""))
				}
				return
			}
			if in == nil {
				t.Fatal("expected an ec:InclusiveNamespaces element, found none")
			}
			if got := in.SelectAttrValue(attrPrefixList, ""); got != tc.wantPL {
				t.Errorf("PrefixList = %q, want %q", got, tc.wantPL)
			}
			// The element must carry the exclusive-c14n namespace binding so it round-trips.
			if got := in.SelectAttrValue("xmlns:ec", ""); got != namespaceExcC14N {
				t.Errorf("xmlns:ec = %q, want %q", got, namespaceExcC14N)
			}
		})
	}
}

// TestSignCovAddInclusiveNamespacesExactlyOne guards the precise guard condition: an
// exclusive-c14n algorithm with a non-empty list emits exactly ONE element (not zero, not
// two), and an inclusive algorithm leaves the parent childless.
func TestSignCovAddInclusiveNamespacesExactlyOne(t *testing.T) {
	parent := etree.NewElement("ds:CanonicalizationMethod")
	addInclusiveNamespaces(parent, AlgExcC14N, []string{"ns1"})
	if n := len(parent.ChildElements()); n != 1 {
		t.Fatalf("exclusive c14n + prefixes: child count = %d, want 1", n)
	}

	inclusive := etree.NewElement("ds:CanonicalizationMethod")
	addInclusiveNamespaces(inclusive, AlgC14N11, []string{"ns1"})
	if n := len(inclusive.ChildElements()); n != 0 {
		t.Fatalf("inclusive c14n: child count = %d, want 0", n)
	}
}

// TestSignCovInclusiveNamespacesThroughSign drives addInclusiveNamespaces via the public
// Signer API: signing with an exclusive-c14n transform that carries InclusivePrefixes must
// embed an ec:InclusiveNamespaces element under the produced Transform, and the signature
// must still verify (the c14n input is consistent with the emitted prefix list).
func TestSignCovInclusiveNamespacesThroughSign(t *testing.T) {
	kp := rsaKey(t)
	doc := parseDoc(t, `<root xmlns:p="urn:p"><p:a Id="a1">A</p:a></root>`)
	sigEl, err := (&Signer{Key: kp.priv, Canonicalization: AlgExcC14N, InclusivePrefixes: []string{"p"}}).
		SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	cm := sigEl.Etree().FindElement("SignedInfo/CanonicalizationMethod")
	if cm == nil {
		t.Fatal("CanonicalizationMethod element missing")
	}
	in := signcovInclusiveNS(cm)
	if in == nil {
		t.Fatal("CanonicalizationMethod missing ec:InclusiveNamespaces despite InclusivePrefixes")
	}
	if got := in.SelectAttrValue(attrPrefixList, ""); got != "p" {
		t.Errorf("CanonicalizationMethod PrefixList = %q, want %q", got, "p")
	}
	verifySig(t, doc, sigEl, kp.pub)
}

// TestSignCovSignInPlaceMissingReference covers the fillDigests error branch of signInPlace:
// a SignedInfo Reference whose URI dereferences to nothing makes signInPlace fail, and Sign
// must propagate the error AND undo its in-tree mutation (remove the half-built Signature),
// leaving the parent exactly as it was.
func TestSignCovSignInPlaceMissingReference(t *testing.T) {
	kp := rsaKey(t)
	doc := parseDoc(t, `<root><a Id="a1">A</a></root>`)
	parent := doc.Root()
	before := len(parent.Etree().ChildElements())

	sigEl, err := (&Signer{Key: kp.priv}).Sign(doc, &Request{
		References: []RefSpec{{URI: "#does-not-exist"}},
		Parent:     parent,
	})
	if err == nil {
		t.Fatal("expected an error signing a reference to a missing element")
	}
	if sigEl != nil {
		t.Errorf("expected nil Signature element on error, got %v", sigEl)
	}
	if after := len(parent.Etree().ChildElements()); after != before {
		t.Errorf("Signature not removed after error: child count before=%d after=%d", before, after)
	}
	if parent.Etree().FindElement("Signature") != nil {
		t.Error("a half-built Signature element was left in the tree after a signing error")
	}
}

// TestSignCovSignInPlaceManifestMissingReference covers the fillDigests error branch that
// runs over a ds:Manifest's inner references (the Manifest loop precedes the SignedInfo loop):
// a manifest inner reference to a missing element must fail the whole signing operation.
func TestSignCovSignInPlaceManifestMissingReference(t *testing.T) {
	kp := rsaKey(t)
	doc := parseDoc(t, `<root><a Id="a1">A</a></root>`)
	parent := doc.Root()
	before := len(parent.Etree().ChildElements())

	_, err := (&Signer{Key: kp.priv}).Sign(doc, &Request{
		Manifests: []ManifestSpec{{
			Id:         "m1",
			References: []RefSpec{{URI: "#missing-in-manifest"}},
		}},
		Parent: parent,
	})
	if err == nil {
		t.Fatal("expected an error: manifest inner reference targets a missing element")
	}
	if after := len(parent.Etree().ChildElements()); after != before {
		t.Errorf("Signature not removed after manifest error: before=%d after=%d", before, after)
	}
}

// TestSignCovPublicKeyOf pins both branches of publicKeyOf: a crypto.Signer key yields its
// public key, while a key that does NOT implement crypto.Signer yields nil (the fail-safe
// fall-through used by KeyValue emission to skip a key it cannot encode).
func TestSignCovPublicKeyOf(t *testing.T) {
	kp := rsaKey(t)
	signer, ok := kp.priv.(crypto.Signer)
	if !ok {
		t.Fatal("rsa key unexpectedly not a crypto.Signer")
	}
	if got := publicKeyOf(kp.priv); got == nil {
		t.Fatal("publicKeyOf returned nil for a crypto.Signer key")
	} else if eq, ok := got.(interface{ Equal(crypto.PublicKey) bool }); !ok || !eq.Equal(signer.Public()) {
		t.Error("publicKeyOf did not return the key's own public key")
	}

	// A non-Signer private key must yield nil rather than panic.
	if got := publicKeyOf(signcovNonSignerKey{}); got != nil {
		t.Errorf("publicKeyOf(non-Signer) = %v, want nil", got)
	}
}
