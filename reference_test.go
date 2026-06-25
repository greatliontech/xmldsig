package xmldsig

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// A compact enveloped signature: Reference URI="" with [enveloped-signature, exclusive-c14n].
// Siblings have no surrounding whitespace so removing the Signature subtree is unambiguous.
const envelopedDoc = `<doc Id="d"><content>hi</content>` +
	`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">` +
	`<ds:SignedInfo>` +
	`<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>` +
	`<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>` +
	`<ds:Reference URI=""><ds:Transforms>` +
	`<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>` +
	`<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>` +
	`</ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>` +
	`<ds:DigestValue>YWJj</ds:DigestValue></ds:Reference>` +
	`</ds:SignedInfo><ds:SignatureValue>ZGVm</ds:SignatureValue></ds:Signature></doc>`

func TestEnvelopedTransformExcludesSignature(t *testing.T) {
	doc := mustParse(t, envelopedDoc)
	sig, err := ParseSignature(findSignatureEl(doc.Root()))
	if err != nil {
		t.Fatal(err)
	}
	ref := sig.SignedInfo.References[0]

	got, err := referenceDigestInput(ref, etreeDoc(doc), nil)
	if err != nil {
		t.Fatal(err)
	}

	// The digest input must equal the exclusive-c14n of the same document with the Signature
	// physically absent (INV-DIGEST-OVER-TRANSFORMED): excluding a subtree == removing it.
	without := mustParse(t, `<doc Id="d"><content>hi</content></doc>`)
	want, err := canonicalizeNodeSet(&nodeSet{doc: etreeDoc(without), withComments: false}, AlgExcC14N, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("\n got  %q\n want %q", got, want)
	}
	if strings.Contains(string(got), "Signature") {
		t.Errorf("digest input still contains the Signature: %q", got)
	}

	// Without the enveloped transform the Signature is included, so the digest input differs —
	// proving the transform actually changes what is digested.
	noEnv := &Reference{HasURI: true, URI: "", Transforms: []Transform{{Algorithm: AlgExcC14N}}}
	incl, err := referenceDigestInput(noEnv, etreeDoc(doc), nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(incl, got) {
		t.Error("omitting the enveloped transform produced the same digest input")
	}
	if !strings.Contains(string(incl), "Signature") {
		t.Error("without enveloped transform, the Signature should be in the digest input")
	}
}

func TestImplicitCanonicalizationIsC14N10(t *testing.T) {
	// The implicit node-set->octets conversion is Canonical XML 1.0 (xmldsig-core1 §4.3.3.2),
	// NOT exclusive c14n. The fixture distinguishes them: C14N 1.0 renders the inherited
	// xmlns:p onto the apex <a>, whereas exclusive would render it on <p:c> instead.
	doc := mustParse(t, `<doc xmlns:p="urn:P"><a Id="x"><p:c/></a></doc>`)
	ref := &Reference{HasURI: true, URI: "#x"} // no transforms => implicit c14n
	got, err := referenceDigestInput(ref, etreeDoc(doc), nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := `<a xmlns:p="urn:P" Id="x"><p:c></p:c></a>`; string(got) != want {
		t.Errorf("implicit c14n not C14N 1.0:\n got  %q\n want %q", got, want)
	}
}

func TestCanonicalizationTransformOnOctetsErrors(t *testing.T) {
	// base64 yields octets; a following canonicalization transform has no node-set to work on.
	doc := mustParse(t, `<doc><data Id="bd">aGVsbG8=</data></doc>`)
	ref := &Reference{HasURI: true, URI: "#bd", Transforms: []Transform{
		{Algorithm: AlgBase64}, {Algorithm: AlgExcC14N},
	}}
	if _, err := referenceDigestInput(ref, etreeDoc(doc), nil); err == nil {
		t.Error("canonicalization transform on octets should error")
	}
}

// TestEnvelopedExcludingApexEmptyNoPanic guards the structural fix: an enveloped transform
// that excludes the apex element itself (a self-referencing Signature) followed by a
// canonicalization yields empty octets, which must be returned cleanly — not misread as a
// node-set and dereferenced (a verifier-DoS nil panic).
func TestEnvelopedExcludingApexEmptyNoPanic(t *testing.T) {
	const src = `<doc><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="S">` +
		`<ds:SignedInfo>` +
		`<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>` +
		`<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>` +
		`<ds:Reference URI="#S"><ds:Transforms>` +
		`<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>` +
		`<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>` +
		`</ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>` +
		`<ds:DigestValue>YWJj</ds:DigestValue></ds:Reference>` +
		`</ds:SignedInfo><ds:SignatureValue>ZGVm</ds:SignatureValue></ds:Signature></doc>`
	doc := mustParse(t, src)
	sig, err := ParseSignature(findSignatureEl(doc.Root()))
	if err != nil {
		t.Fatal(err)
	}
	got, err := referenceDigestInput(sig.SignedInfo.References[0], etreeDoc(doc), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 0 {
		t.Errorf("expected empty digest input, got %q", got)
	}
}

func TestBase64Transform(t *testing.T) {
	doc := mustParse(t, `<doc><data Id="bd">aGVsbG8=</data></doc>`)
	ref := &Reference{HasURI: true, URI: "#bd", Transforms: []Transform{{Algorithm: AlgBase64}}}
	got, err := referenceDigestInput(ref, etreeDoc(doc), nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello" {
		t.Errorf("base64 transform = %q, want hello", got)
	}
}

func TestSameDocumentReferenceExcludesComments(t *testing.T) {
	// Even with a WithComments canonicalization, a same-document reference's node-set excludes
	// comments, so the comment must not appear in the digest input.
	doc := mustParse(t, `<doc><!--secret--><content>hi</content></doc>`)
	ref := &Reference{HasURI: true, URI: "", Transforms: []Transform{{Algorithm: AlgExcC14NWithComments}}}
	got, err := referenceDigestInput(ref, etreeDoc(doc), nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "secret") {
		t.Errorf("comment leaked into digest input: %q", got)
	}
}

func TestReferenceDigestInputErrorScoping(t *testing.T) {
	// A dereference failure is SIGNED_DATA_NOT_FOUND; a permitted transform failing at runtime over
	// data that WAS obtained is a reference-PROCESSING failure (→ FORMAT_FAILURE). The two must not
	// collapse to one sub-indication (§5.2.6 / §5.2.7: SIGNED_DATA_NOT_FOUND vs FORMAT_FAILURE).
	doc := mustParse(t, `<doc><bad Id="bad">!!! not base64 !!!</bad></doc>`)

	deref := &Reference{HasURI: true, URI: "#missing"}
	if _, err := referenceDigestInput(deref, etreeDoc(doc), nil); !errors.Is(err, ErrSignedDataNotFound) || errors.Is(err, ErrReferenceProcessing) {
		t.Errorf("dereference failure: got %v, want ErrSignedDataNotFound (not ErrReferenceProcessing)", err)
	}

	transform := &Reference{HasURI: true, URI: "#bad", Transforms: []Transform{{Algorithm: AlgBase64}}}
	if _, err := referenceDigestInput(transform, etreeDoc(doc), nil); !errors.Is(err, ErrReferenceProcessing) || errors.Is(err, ErrSignedDataNotFound) {
		t.Errorf("transform runtime failure: got %v, want ErrReferenceProcessing (not ErrSignedDataNotFound)", err)
	}

	// ...and they map to distinct §5.2 sub-indications.
	if ind, sub := classifyValidation(fmt.Errorf("r: %w", ErrReferenceProcessing), nil); ind != Indeterminate || sub != FormatFailure {
		t.Errorf("ErrReferenceProcessing classified as %s/%s, want INDETERMINATE/FORMAT_FAILURE", ind, sub)
	}
	if ind, sub := classifyValidation(fmt.Errorf("r: %w", ErrSignedDataNotFound), nil); ind != Indeterminate || sub != SignedDataNotFound {
		t.Errorf("ErrSignedDataNotFound classified as %s/%s, want INDETERMINATE/SIGNED_DATA_NOT_FOUND", ind, sub)
	}
}

func TestReferenceDigestInputErrors(t *testing.T) {
	doc := mustParse(t, `<doc><a Id="x"/><b Id="dup"/><c Id="dup"/></doc>`)
	cases := []struct {
		name string
		ref  *Reference
	}{
		{"absent URI", &Reference{HasURI: false}},
		{"external URI", &Reference{HasURI: true, URI: "https://example.com/x"}},
		{"target not found", &Reference{HasURI: true, URI: "#missing"}},
		{"duplicate id", &Reference{HasURI: true, URI: "#dup"}},
		{"xpointer", &Reference{HasURI: true, URI: "#xpointer(/)"}},
		{"XSLT transform", &Reference{HasURI: true, URI: "", Transforms: []Transform{{Algorithm: AlgXSLT}}}},
		{"XPath transform", &Reference{HasURI: true, URI: "", Transforms: []Transform{{Algorithm: AlgXPath}}}},
		{"unknown transform", &Reference{HasURI: true, URI: "", Transforms: []Transform{{Algorithm: "urn:made-up"}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := referenceDigestInput(tc.ref, etreeDoc(doc), nil); err == nil {
				t.Errorf("expected error for %s", tc.name)
			}
		})
	}
}

func TestEnvelopedOnOctetsErrors(t *testing.T) {
	// base64 succeeds and yields octets; a following enveloped transform requires a node-set,
	// so the type mismatch must error.
	doc := mustParse(t, `<doc><data Id="bd">aGVsbG8=</data></doc>`)
	ref := &Reference{HasURI: true, URI: "#bd", Transforms: []Transform{
		{Algorithm: AlgBase64},
		{Algorithm: AlgEnvelopedSignature},
	}}
	_, err := referenceDigestInput(ref, etreeDoc(doc), nil)
	if err == nil || !strings.Contains(err.Error(), "node-set") {
		t.Errorf("enveloped on octets: err=%v, want a node-set type error", err)
	}
}
