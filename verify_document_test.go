package xmldsig

import (
	"crypto/x509"
	"strings"
	"testing"

	"github.com/beevik/etree"
)

func TestVerifyDocument(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	v := &Verifier{Roots: rootsOf(ca)}

	// No root element.
	if _, err := v.VerifyDocument(etree.NewDocument()); err == nil || !strings.Contains(err.Error(), "no root") {
		t.Errorf("empty document: err = %v, want a 'no root element' error", err)
	}

	// A document with no signature.
	if _, err := v.VerifyDocument(parseDoc(t, `<doc><content>x</content></doc>`)); err == nil || !strings.Contains(err.Error(), "no signature") {
		t.Errorf("unsigned document: err = %v, want a 'no signature found' error", err)
	}

	// Exactly one signature → verifies (the dispatch reaches Verify).
	signed := parseDoc(t, `<doc><content>x</content></doc>`)
	if _, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}}).SignEnveloped(signed, signed.Root()); err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyDocument(signed); err != nil {
		t.Errorf("single signature: VerifyDocument error: %v", err)
	}

	// Two signatures → refuse to guess which (the caller must verify one explicitly).
	two := parseDoc(t, `<doc><content>x</content></doc>`)
	if _, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}}).SignEnveloped(two, two.Root()); err != nil {
		t.Fatal(err)
	}
	if _, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}}).SignEnveloped(two, two.Root()); err != nil {
		t.Fatal(err)
	}
	if got := FindSignatures(two.Root()); len(got) != 2 {
		t.Fatalf("expected 2 signatures in the document, found %d", len(got))
	}
	if _, err := v.VerifyDocument(two); err == nil || !strings.Contains(err.Error(), "verify one explicitly") {
		t.Errorf("two signatures: err = %v, want a 'verify one explicitly' error", err)
	}
}
