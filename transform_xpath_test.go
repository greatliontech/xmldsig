package xmldsig

import (
	"bytes"
	"crypto/x509"
	"errors"
	"strings"
	"testing"

	"github.com/beevik/etree"
)

// xpathTransformEl builds a detached ds:Transform element carrying an XPath expression, with the
// given prefix bound to nsURI — mimicking the <ds:Transform><ds:XPath>…</ds:XPath></ds:Transform>
// the Spanish e-government stack emits on the document reference.
func xpathTransformEl(prefix, nsURI, expr string) *etree.Element {
	tx := etree.NewElement("ds:Transform")
	tx.CreateAttr("Algorithm", string(AlgXPath))
	xp := tx.CreateElement(prefix + ":XPath")
	xp.CreateAttr("xmlns:"+prefix, nsURI)
	xp.SetText(expr)
	return tx
}

// TestXPathIdiomChainEquivalence proves the [enveloped, c14n, xpath] document-reference chain (the
// AutoFirma desktop shape) digests the SAME octets as the [enveloped, c14n] chain for a single
// signature: the not(ancestor-or-self::ds:Signature) idiom excludes the (already-enveloped-removed)
// signature, the octet→node-set re-parse round-trips the canonical form, and the final implicit
// Canonical XML is idempotent. This exercises idiom recognition + the §4.4.3.2 re-parse end to end.
func TestXPathIdiomChainEquivalence(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><content>hello</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, Canonicalization: AlgC14N10}).
		SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	sig, err := ParseSignature(sigEl)
	if err != nil {
		t.Fatal(err)
	}
	var ref *Reference
	for _, r := range sig.SignedInfo.References {
		if r.HasURI && r.URI == "" {
			ref = r
		}
	}
	if ref == nil {
		t.Fatal("no document reference (URI=\"\") found")
	}

	// octets over the as-signed [enveloped, c14n] chain.
	base, err := referenceDigestInput(ref, doc, defaultIDAttrs)
	if err != nil {
		t.Fatalf("base chain: %v", err)
	}
	// Append the XPath idiom, making the chain [enveloped, c14n, xpath]; recompute.
	ref.Transforms = append(ref.Transforms, Transform{
		Algorithm: AlgXPath,
		El:        xpathTransformEl("ds", NamespaceDS, "not(ancestor-or-self::ds:Signature)"),
	})
	withXPath, err := referenceDigestInput(ref, doc, defaultIDAttrs)
	if err != nil {
		t.Fatalf("xpath chain: %v", err)
	}
	if !bytes.Equal(base, withXPath) {
		t.Errorf("xpath idiom changed the digested octets:\n base=%q\n xpath=%q", base, withXPath)
	}
}

// TestXPathIdiomExcludesAllSignatures pins the idiom's defining semantics: not(ancestor-or-self::
// ds:Signature) drops EVERY ds:Signature subtree, not just an enveloping one. Two ds:Signature
// elements are present; after the XPath transform the canonical octets must contain neither, while a
// foreign-namespace element named Signature is retained (only NamespaceDS is excluded). This gives
// the exclusion loop (transform.go) teeth that the single-signature equivalence test cannot.
func TestXPathIdiomExcludesAllSignatures(t *testing.T) {
	doc := parseDoc(t, `<root xmlns:ds="http://www.w3.org/2000/09/xmldsig#">`+
		`<ds:Signature><kept>S1</kept></ds:Signature>`+
		`<data>D</data>`+
		`<ds:Signature><kept>S2</kept></ds:Signature>`+
		`<other:Signature xmlns:other="urn:example:other">FOREIGN</other:Signature>`+
		`</root>`)
	ref := &Reference{
		HasURI: true, URI: "", DigestMethod: AlgSHA256,
		Transforms: []Transform{{
			Algorithm: AlgXPath,
			El:        xpathTransformEl("ds", NamespaceDS, "not(ancestor-or-self::ds:Signature)"),
		}},
	}
	octets, err := referenceDigestInput(ref, doc, defaultIDAttrs)
	if err != nil {
		t.Fatal(err)
	}
	got := string(octets)
	if strings.Contains(got, "S1") || strings.Contains(got, "S2") {
		t.Errorf("a ds:Signature subtree survived the idiom: %q", got)
	}
	if !strings.Contains(got, "D") {
		t.Errorf("non-signature data was dropped: %q", got)
	}
	if !strings.Contains(got, "FOREIGN") {
		t.Errorf("a foreign-namespace Signature was wrongly excluded (only NamespaceDS must be): %q", got)
	}
}

// TestXPathIdiomRecognition pins which XPath expressions are accepted: only
// not(ancestor-or-self::PREFIX:Signature) with PREFIX bound to the XML-DSig namespace. Everything
// else fails closed — including the same text with the prefix bound to a different namespace (the
// digest-the-wrong-octets trap).
func TestXPathIdiomRecognition(t *testing.T) {
	cases := []struct {
		name           string
		prefix, ns     string
		expr           string
		wantRecognized bool
	}{
		{"ds-bound-dsig", "ds", NamespaceDS, "not(ancestor-or-self::ds:Signature)", true},
		{"other-prefix-bound-dsig", "dsig", NamespaceDS, "not(ancestor-or-self::dsig:Signature)", true},
		{"whitespace-tolerated", "ds", NamespaceDS, "  not( ancestor-or-self:: ds:Signature )  ", true},
		{"prefix-bound-non-dsig", "ds", "http://evil.example/ns", "not(ancestor-or-self::ds:Signature)", false},
		{"prefix-mismatch-unbound", "ds", NamespaceDS, "not(ancestor-or-self::other:Signature)", false},
		{"different-element", "ds", NamespaceDS, "not(ancestor-or-self::ds:Object)", false},
		{"general-xpath", "ds", NamespaceDS, "true()", false},
		{"affirmative-not-negated", "ds", NamespaceDS, "ancestor-or-self::ds:Signature", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			el := xpathTransformEl(tc.prefix, tc.ns, tc.expr)
			if got := isSignatureExclusionXPath(el); got != tc.wantRecognized {
				t.Errorf("isSignatureExclusionXPath = %v, want %v", got, tc.wantRecognized)
			}
			// A non-idiom expression must fail closed in the transform itself.
			if !tc.wantRecognized {
				if _, err := transformXPath(nodeData(&nodeSet{}), Transform{Algorithm: AlgXPath, El: el}); !errors.Is(err, ErrUnsupportedTransform) {
					t.Errorf("transformXPath on non-idiom: got %v, want ErrUnsupportedTransform", err)
				}
			}
		})
	}
}

// TestXPathTransformOptIn verifies the algorithm allow-list gate: the XPath transform is absent from
// DefaultPolicy.Transform (refused by default, preserving the secure posture) and is honored only
// when the caller adds AlgXPath to Policy.Transform.
func TestXPathTransformOptIn(t *testing.T) {
	si := &SignedInfo{
		CanonicalizationMethod: AlgExcC14N,
		SignatureMethod:        AlgRSASHA256,
		References: []*Reference{{
			DigestMethod: AlgSHA256, HasURI: true, URI: "",
			Transforms: []Transform{{Algorithm: AlgEnvelopedSignature}, {Algorithm: AlgXPath}},
		}},
	}
	v := &Verifier{}
	if err := v.checkAlgorithms(si, DefaultPolicy()); !errors.Is(err, ErrAlgorithmNotAllowed) {
		t.Errorf("default policy: got %v, want ErrAlgorithmNotAllowed (XPath not opted in)", err)
	}
	pol := DefaultPolicy()
	pol.Transform[AlgXPath] = true
	if err := v.checkAlgorithms(si, pol); err != nil {
		t.Errorf("XPath opted in: unexpected %v", err)
	}
}
