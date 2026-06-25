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

// canonMinusSignaturesOracle is an INDEPENDENT oracle for the idioms' meaning: it physically removes
// every ds:Signature subtree from a fresh parse of src and canonicalizes the whole document with
// Canonical XML 1.0 — taking a different route than the transforms' c14n-Excluded mechanism, so a bug
// in either is not masked. Both XPath idioms must reproduce these octets.
func canonMinusSignaturesOracle(t *testing.T, src string) []byte {
	t.Helper()
	doc := parseDoc(t, src)
	for _, sig := range FindSignatures(doc.Root()) {
		if p := sig.Etree().Parent(); p != nil {
			p.RemoveChild(sig.Etree())
		}
	}
	octets, err := canonicalizeNodeSet(&nodeSet{doc: etreeDoc(doc), withComments: false}, AlgC14N10, nil)
	if err != nil {
		t.Fatalf("oracle canonicalize %q: %v", src, err)
	}
	return octets
}

// TestXPathIdiomFaithfulnessCorpus cross-checks both idioms against the independent oracle over a
// corpus of signature layouts: none, one, many, nested, root-declared vs signature-declared ds, and a
// foreign-namespace element named Signature (which must survive). Each idiom's referenceDigestInput
// octets must equal canonicalize(document − all ds:Signature subtrees).
func TestXPathIdiomFaithfulnessCorpus(t *testing.T) {
	const ds = `xmlns:ds="http://www.w3.org/2000/09/xmldsig#"`
	corpus := []string{
		`<root ` + ds + `><a>x</a></root>`,
		`<root ` + ds + `><ds:Signature><v>1</v></ds:Signature><a>y</a></root>`,
		`<root ` + ds + `><a>1</a><ds:Signature/><b>2</b><ds:Signature><deep><n k="v"/></deep></ds:Signature></root>`,
		`<root><x>a</x><ds:Signature ` + ds + `><inner>z</inner></ds:Signature></root>`,
		`<root ` + ds + ` xmlns:o="urn:o"><o:Signature>FOREIGN</o:Signature><ds:Signature><s/></ds:Signature><data o:attr="k">D</data></root>`,
		`<root ` + ds + `><wrap><ds:Signature><deep/></ds:Signature></wrap><tail>t</tail></root>`,
	}
	idioms := []struct {
		name string
		alg  AlgorithmID
		el   func() *etree.Element
	}{
		{"xpath", AlgXPath, func() *etree.Element {
			return xpathTransformEl("ds", NamespaceDS, "not(ancestor-or-self::ds:Signature)")
		}},
		{"filter2", AlgXPathFilter2, func() *etree.Element {
			return filter2TransformEl(string(AlgXPathFilter2), "subtract", "ds", NamespaceDS, "/descendant::ds:Signature")
		}},
	}
	for _, src := range corpus {
		oracle := canonMinusSignaturesOracle(t, src)
		for _, id := range idioms {
			ref := &Reference{HasURI: true, URI: "", DigestMethod: AlgSHA256, Transforms: []Transform{{Algorithm: id.alg, el: id.el()}}}
			got, err := referenceDigestInput(ref, etreeDoc(parseDoc(t, src)), defaultIDAttrs)
			if err != nil {
				t.Errorf("%s on %q: %v", id.name, src, err)
				continue
			}
			if !bytes.Equal(got, oracle) {
				t.Errorf("%s on %q diverges from oracle:\n got=%q\n want=%q", id.name, src, got, oracle)
			}
		}
	}
}

// FuzzXPathIdiomRecognizers fuzzes the recognizers with arbitrary expression text. Invariants over ALL
// inputs: (1) recognition and transform application never panic; (2) if an expression is recognized,
// applying it produces the faithful "exclude every ds:Signature subtree" octets (== the independent
// oracle) — so the recognizer can never accept an expression whose effect differs from the idiom;
// (3) if not recognized, the transform fails closed (errors), never silently passing data through.
func FuzzXPathIdiomRecognizers(f *testing.F) {
	for _, s := range []string{
		"not(ancestor-or-self::ds:Signature)", "/descendant::ds:Signature", "//ds:Signature",
		"true()", "id('foo')", "", "not(", "ancestor-or-self::ds:Signature",
		"not(ancestor-or-self::ds:Object)", "not(ancestor-or-self::evil:Signature)",
		" not( ancestor-or-self:: ds:Signature ) ", "/descendant::ds:Signature[1]",
	} {
		f.Add(s)
	}
	const src = `<root xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Signature><x>s</x></ds:Signature><a>d</a></root>`
	f.Fuzz(func(t *testing.T, expr string) {
		oracle := canonMinusSignaturesOracle(t, src)
		check := func(alg AlgorithmID, el *etree.Element, recognized bool) {
			ref := &Reference{HasURI: true, URI: "", DigestMethod: AlgSHA256, Transforms: []Transform{{Algorithm: alg, el: el}}}
			got, err := referenceDigestInput(ref, etreeDoc(parseDoc(t, src)), defaultIDAttrs)
			if recognized {
				if err != nil {
					t.Fatalf("recognized expr %q but transform errored: %v", expr, err)
				}
				if !bytes.Equal(got, oracle) {
					t.Errorf("recognized expr %q but octets diverge from the faithful exclusion", expr)
				}
			} else if err == nil {
				t.Fatalf("expr %q not recognized yet the transform succeeded (must fail closed)", expr)
			}
		}
		xp := xpathTransformEl("ds", NamespaceDS, expr)
		check(AlgXPath, xp, isSignatureExclusionXPath(xp))
		f2 := filter2TransformEl(string(AlgXPathFilter2), "subtract", "ds", NamespaceDS, expr)
		check(AlgXPathFilter2, f2, isSignatureSubtractFilter2(f2))
	})
}

// filter2TransformEl builds a detached XPath Filter 2.0 ds:Transform with one <XPath> filter, where
// the <XPath> element is in namespace xpathNS, carries Filter=filter, and its expression uses sigPrefix
// bound to sigNS — mimicking the form the EU DSS library emits for enveloped XAdES.
func filter2TransformEl(xpathNS, filter, sigPrefix, sigNS, expr string) *etree.Element {
	tx := etree.NewElement("ds:Transform")
	tx.CreateAttr("Algorithm", string(AlgXPathFilter2))
	xp := tx.CreateElement("xf:XPath")
	xp.CreateAttr("xmlns:xf", xpathNS)
	xp.CreateAttr("Filter", filter)
	xp.CreateAttr("xmlns:"+sigPrefix, sigNS)
	xp.SetText(expr)
	return tx
}

// TestXPathFilter2EquivalentToXPathIdiom proves the DSS Filter 2.0 idiom (subtract
// /descendant::ds:Signature) digests the SAME octets as the plain-XPath idiom
// (not(ancestor-or-self::ds:Signature)) — both denote "exclude every ds:Signature subtree". A
// multi-signature document exercises the exclusion of ALL signatures, and a foreign-namespace
// Signature must survive (only NamespaceDS is excluded).
func TestXPathFilter2EquivalentToXPathIdiom(t *testing.T) {
	const src = `<root xmlns:ds="http://www.w3.org/2000/09/xmldsig#">` +
		`<ds:Signature><kept>S1</kept></ds:Signature>` +
		`<data>D</data>` +
		`<ds:Signature><kept>S2</kept></ds:Signature>` +
		`<other:Signature xmlns:other="urn:example:other">FOREIGN</other:Signature>` +
		`</root>`
	filter2Ref := &Reference{HasURI: true, URI: "", DigestMethod: AlgSHA256, Transforms: []Transform{{
		Algorithm: AlgXPathFilter2,
		el:        filter2TransformEl(string(AlgXPathFilter2), "subtract", "ds", NamespaceDS, "/descendant::ds:Signature"),
	}}}
	xpathRef := &Reference{HasURI: true, URI: "", DigestMethod: AlgSHA256, Transforms: []Transform{{
		Algorithm: AlgXPath,
		el:        xpathTransformEl("ds", NamespaceDS, "not(ancestor-or-self::ds:Signature)"),
	}}}

	f2, err := referenceDigestInput(filter2Ref, etreeDoc(parseDoc(t, src)), defaultIDAttrs)
	if err != nil {
		t.Fatalf("filter2 chain: %v", err)
	}
	xp, err := referenceDigestInput(xpathRef, etreeDoc(parseDoc(t, src)), defaultIDAttrs)
	if err != nil {
		t.Fatalf("xpath chain: %v", err)
	}
	if !bytes.Equal(f2, xp) {
		t.Errorf("Filter2 idiom differs from XPath idiom:\n filter2=%q\n xpath=%q", f2, xp)
	}
	got := string(f2)
	if strings.Contains(got, "S1") || strings.Contains(got, "S2") {
		t.Errorf("a ds:Signature subtree survived the Filter2 idiom: %q", got)
	}
	if !strings.Contains(got, "D") || !strings.Contains(got, "FOREIGN") {
		t.Errorf("Filter2 idiom dropped non-signature content: %q", got)
	}
}

// TestXPathFilter2Recognition pins which Filter 2.0 transforms are accepted: exactly one
// Filter="subtract" /descendant::ds:Signature (or //) with the prefix bound to XML-DSig. Everything
// else fails closed.
func TestXPathFilter2Recognition(t *testing.T) {
	f2 := string(AlgXPathFilter2)
	cases := []struct {
		name           string
		el             *etree.Element
		wantRecognized bool
	}{
		{"subtract-descendant", filter2TransformEl(f2, "subtract", "ds", NamespaceDS, "/descendant::ds:Signature"), true},
		{"subtract-double-slash", filter2TransformEl(f2, "subtract", "ds", NamespaceDS, "//ds:Signature"), true},
		{"other-prefix-bound-dsig", filter2TransformEl(f2, "subtract", "dsig", NamespaceDS, "/descendant::dsig:Signature"), true},
		{"intersect-not-subtract", filter2TransformEl(f2, "intersect", "ds", NamespaceDS, "/descendant::ds:Signature"), false},
		{"union-not-subtract", filter2TransformEl(f2, "union", "ds", NamespaceDS, "/descendant::ds:Signature"), false},
		{"prefix-bound-non-dsig", filter2TransformEl(f2, "subtract", "ds", "http://evil.example/ns", "/descendant::ds:Signature"), false},
		{"different-target", filter2TransformEl(f2, "subtract", "ds", NamespaceDS, "/descendant::ds:Object"), false},
		{"id-selector", filter2TransformEl(f2, "subtract", "ds", NamespaceDS, `id("foo")`), false},
		{"wrong-xpath-element-namespace", filter2TransformEl("urn:not:filter2", "subtract", "ds", NamespaceDS, "/descendant::ds:Signature"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isSignatureSubtractFilter2(tc.el); got != tc.wantRecognized {
				t.Errorf("isSignatureSubtractFilter2 = %v, want %v", got, tc.wantRecognized)
			}
			if !tc.wantRecognized {
				if _, err := transformXPathFilter2(nodeData(&nodeSet{}), Transform{Algorithm: AlgXPathFilter2, el: tc.el}); !errors.Is(err, ErrUnsupportedTransform) {
					t.Errorf("transformXPathFilter2 on non-idiom: got %v, want ErrUnsupportedTransform", err)
				}
			}
		})
	}

	// A transform carrying TWO filters is not the bounded single-subtract idiom — fail closed.
	twoFilters := filter2TransformEl(f2, "subtract", "ds", NamespaceDS, "/descendant::ds:Signature")
	extra := twoFilters.CreateElement("xf2:XPath")
	extra.CreateAttr("xmlns:xf2", f2)
	extra.CreateAttr("Filter", "subtract")
	extra.SetText("//ds:Signature")
	if isSignatureSubtractFilter2(twoFilters) {
		t.Error("a two-filter Filter2 transform must not be recognized as the bounded idiom")
	}

	// The Filter attribute must be UNPREFIXED: a namespaced bad:Filter="subtract" (with the real,
	// unprefixed Filter saying "union", or absent) must NOT be read as subtract.
	nsFilter := etree.NewElement("ds:Transform")
	nsFilter.CreateAttr("Algorithm", string(AlgXPathFilter2))
	nxp := nsFilter.CreateElement("xf:XPath")
	nxp.CreateAttr("xmlns:xf", f2)
	nxp.CreateAttr("xmlns:bad", "urn:example:bad")
	nxp.CreateAttr("bad:Filter", "subtract")
	nxp.CreateAttr("Filter", "union")
	nxp.CreateAttr("xmlns:ds", NamespaceDS)
	nxp.SetText("/descendant::ds:Signature")
	if isSignatureSubtractFilter2(nsFilter) {
		t.Error("a namespaced bad:Filter must not satisfy the unprefixed Filter=subtract requirement")
	}

	// A child element inside <XPath> (not pure character data) must fail closed.
	withChild := filter2TransformEl(f2, "subtract", "ds", NamespaceDS, "/descendant::ds:Signature")
	withChild.ChildElements()[0].CreateElement("foo")
	if isSignatureSubtractFilter2(withChild) {
		t.Error("an <XPath> with a child element must not be recognized as the idiom")
	}
}

// TestXPathFilter2OptIn verifies AlgXPathFilter2 is refused by default and honored only when the
// policy opts in.
func TestXPathFilter2OptIn(t *testing.T) {
	si := &SignedInfo{
		CanonicalizationMethod: AlgExcC14N,
		SignatureMethod:        AlgRSASHA256,
		References: []*Reference{{
			DigestMethod: AlgSHA256, HasURI: true, URI: "",
			Transforms: []Transform{{Algorithm: AlgXPathFilter2}, {Algorithm: AlgExcC14N}},
		}},
	}
	v := &Verifier{}
	if err := v.checkAlgorithms(si, DefaultPolicy()); !errors.Is(err, ErrAlgorithmNotAllowed) {
		t.Errorf("default policy: got %v, want ErrAlgorithmNotAllowed (Filter2 not opted in)", err)
	}
	pol := DefaultPolicy()
	pol.Transform[AlgXPathFilter2] = true
	if err := v.checkAlgorithms(si, pol); err != nil {
		t.Errorf("Filter2 opted in: unexpected %v", err)
	}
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
	base, err := referenceDigestInput(ref, etreeDoc(doc), defaultIDAttrs)
	if err != nil {
		t.Fatalf("base chain: %v", err)
	}
	// Append the XPath idiom, making the chain [enveloped, c14n, xpath]; recompute.
	ref.Transforms = append(ref.Transforms, Transform{
		Algorithm: AlgXPath,
		el:        xpathTransformEl("ds", NamespaceDS, "not(ancestor-or-self::ds:Signature)"),
	})
	withXPath, err := referenceDigestInput(ref, etreeDoc(doc), defaultIDAttrs)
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
			el:        xpathTransformEl("ds", NamespaceDS, "not(ancestor-or-self::ds:Signature)"),
		}},
	}
	octets, err := referenceDigestInput(ref, etreeDoc(doc), defaultIDAttrs)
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
				if _, err := transformXPath(nodeData(&nodeSet{}), Transform{Algorithm: AlgXPath, el: el}); !errors.Is(err, ErrUnsupportedTransform) {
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
