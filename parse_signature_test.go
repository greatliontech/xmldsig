package xmldsig

import (
	"bytes"
	"testing"

	"github.com/beevik/etree"
)

// A representative enveloped signature: exclusive c14n with a PrefixList, RSA-SHA256, one
// reference with an enveloped-signature + exclusive-c14n transform chain, KeyInfo, and an
// Object carrying a Manifest. Digest/SignatureValue are base64 of "abc"/"def".
const sampleSignature = `<doc>
  <data Id="data">hello</data>
  <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="sig1">
    <ds:SignedInfo Id="si1">
      <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#">
        <ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="a b"/>
      </ds:CanonicalizationMethod>
      <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
      <ds:Reference URI="#data" Type="http://www.w3.org/2000/09/xmldsig#Object">
        <ds:Transforms>
          <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
          <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
        </ds:Transforms>
        <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
        <ds:DigestValue>YWJj</ds:DigestValue>
      </ds:Reference>
    </ds:SignedInfo>
    <ds:SignatureValue>ZGVm</ds:SignatureValue>
    <ds:KeyInfo Id="ki1"><ds:KeyName>signer</ds:KeyName></ds:KeyInfo>
    <ds:Object Id="obj1">
      <ds:Manifest Id="m1">
        <ds:Reference URI="#x">
          <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
          <ds:DigestValue>YWJj</ds:DigestValue>
        </ds:Reference>
      </ds:Manifest>
    </ds:Object>
  </ds:Signature>
</doc>`

func mustParse(t *testing.T, src string) *etree.Document {
	t.Helper()
	d, err := ParseString(src)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func findSignatureEl(root *etree.Element) *etree.Element {
	if nsLocal(root, NamespaceDS, elemSignature) {
		return root
	}
	for _, c := range root.ChildElements() {
		if r := findSignatureEl(c); r != nil {
			return r
		}
	}
	return nil
}

func TestParseSignature(t *testing.T) {
	doc := mustParse(t, sampleSignature)
	sig, err := ParseSignature(findSignatureEl(doc.Root()))
	if err != nil {
		t.Fatal(err)
	}

	if sig.Id != "sig1" {
		t.Errorf("Signature Id = %q", sig.Id)
	}
	si := sig.SignedInfo
	if si.Id != "si1" {
		t.Errorf("SignedInfo Id = %q", si.Id)
	}
	if si.CanonicalizationMethod != AlgExcC14N {
		t.Errorf("c14n method = %q", si.CanonicalizationMethod)
	}
	if got := si.C14NInclusivePrefixes; len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("c14n PrefixList = %v, want [a b]", got)
	}
	if si.SignatureMethod != AlgRSASHA256 {
		t.Errorf("sig method = %q", si.SignatureMethod)
	}
	if len(si.References) != 1 {
		t.Fatalf("references = %d, want 1", len(si.References))
	}
	ref := si.References[0]
	if !ref.HasURI || ref.URI != "#data" {
		t.Errorf("ref URI = %q hasURI=%v", ref.URI, ref.HasURI)
	}
	if ref.Type != "http://www.w3.org/2000/09/xmldsig#Object" {
		t.Errorf("ref Type = %q", ref.Type)
	}
	if len(ref.Transforms) != 2 ||
		ref.Transforms[0].Algorithm != AlgEnvelopedSignature ||
		ref.Transforms[1].Algorithm != AlgExcC14N {
		t.Errorf("transforms = %v", ref.Transforms)
	}
	if ref.DigestMethod != AlgSHA256 {
		t.Errorf("digest method = %q", ref.DigestMethod)
	}
	if !bytes.Equal(ref.DigestValue, []byte("abc")) {
		t.Errorf("digest value = %q, want abc", ref.DigestValue)
	}
	if !bytes.Equal(sig.SignatureValue, []byte("def")) {
		t.Errorf("signature value = %q, want def", sig.SignatureValue)
	}
	if sig.KeyInfo == nil || sig.KeyInfo.Id != "ki1" {
		t.Errorf("keyinfo = %v", sig.KeyInfo)
	}
	if len(sig.Objects) != 1 || sig.Objects[0].Id != "obj1" {
		t.Fatalf("objects = %v", sig.Objects)
	}
	obj := sig.Objects[0]
	if len(obj.Manifests) != 1 || obj.Manifests[0].Id != "m1" {
		t.Fatalf("manifests = %v", obj.Manifests)
	}
	if len(obj.Manifests[0].References) != 1 || obj.Manifests[0].References[0].URI != "#x" {
		t.Errorf("manifest refs = %v", obj.Manifests[0].References)
	}
}

func TestParseSignaturePrefixIndependent(t *testing.T) {
	// A signature using the default namespace (no prefix) must parse identically — membership
	// is by resolved namespace URI, not the literal prefix.
	const src = `<Signature xmlns="http://www.w3.org/2000/09/xmldsig#" Id="s">
	  <SignedInfo>
	    <CanonicalizationMethod Algorithm="http://www.w3.org/2006/12/xml-c14n11"/>
	    <SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"/>
	    <Reference URI=""><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>YWJj</DigestValue></Reference>
	  </SignedInfo>
	  <SignatureValue>ZGVm</SignatureValue>
	</Signature>`
	doc := mustParse(t, src)
	sig, err := ParseSignature(doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if sig.SignedInfo.CanonicalizationMethod != AlgC14N11 || sig.SignedInfo.SignatureMethod != AlgECDSASHA256 {
		t.Errorf("methods = %q / %q", sig.SignedInfo.CanonicalizationMethod, sig.SignedInfo.SignatureMethod)
	}
	// URI="" (whole document) must be distinguished from an absent URI.
	if r := sig.SignedInfo.References[0]; !r.HasURI || r.URI != "" {
		t.Errorf("URI=\"\" parsed as URI=%q hasURI=%v", r.URI, r.HasURI)
	}
}

func TestParseSignatureRejectsMalformed(t *testing.T) {
	cases := map[string]string{
		"not a signature":        `<foo/>`,
		"missing SignedInfo":     `<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignatureValue>ZGVm</SignatureValue></Signature>`,
		"missing SignatureValue": `<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="x"/><SignatureMethod Algorithm="y"/><Reference><DigestMethod Algorithm="z"/><DigestValue>YWJj</DigestValue></Reference></SignedInfo></Signature>`,
		"no Reference":           `<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="x"/><SignatureMethod Algorithm="y"/></SignedInfo><SignatureValue>ZGVm</SignatureValue></Signature>`,
		// Cardinality: the exactly-one elements must reject duplicates (signature-wrapping).
		"two SignedInfo": `<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">` +
			`<SignedInfo><CanonicalizationMethod Algorithm="x"/><SignatureMethod Algorithm="y"/><Reference><DigestMethod Algorithm="z"/><DigestValue>YWJj</DigestValue></Reference></SignedInfo>` +
			`<SignedInfo><CanonicalizationMethod Algorithm="x"/><SignatureMethod Algorithm="y"/><Reference><DigestMethod Algorithm="z"/><DigestValue>YWJj</DigestValue></Reference></SignedInfo>` +
			`<SignatureValue>ZGVm</SignatureValue></Signature>`,
		"two SignatureValue": `<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">` +
			`<SignedInfo><CanonicalizationMethod Algorithm="x"/><SignatureMethod Algorithm="y"/><Reference><DigestMethod Algorithm="z"/><DigestValue>YWJj</DigestValue></Reference></SignedInfo>` +
			`<SignatureValue>ZGVm</SignatureValue><SignatureValue>ZGVm</SignatureValue></Signature>`,
		"two DigestValue in Reference": `<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">` +
			`<SignedInfo><CanonicalizationMethod Algorithm="x"/><SignatureMethod Algorithm="y"/><Reference><DigestMethod Algorithm="z"/><DigestValue>YWJj</DigestValue><DigestValue>ZGVm</DigestValue></Reference></SignedInfo>` +
			`<SignatureValue>ZGVm</SignatureValue></Signature>`,
		"two Transforms in Reference": `<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">` +
			`<SignedInfo><CanonicalizationMethod Algorithm="x"/><SignatureMethod Algorithm="y"/><Reference><Transforms/><Transforms><Transform Algorithm="urn:hidden"/></Transforms><DigestMethod Algorithm="z"/><DigestValue>YWJj</DigestValue></Reference></SignedInfo>` +
			`<SignatureValue>ZGVm</SignatureValue></Signature>`,
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			doc := mustParse(t, src)
			if _, err := ParseSignature(doc.Root()); err == nil {
				t.Errorf("expected error for %s", name)
			}
		})
	}
}
