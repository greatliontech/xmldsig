package xmldsig

import (
	"crypto/x509"
	"testing"
)

func TestSignManifest(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	_ = caKey
	doc := parseDoc(t, `<root><d1 Id="d1">payload-one</d1><d2 Id="d2">payload-two</d2></root>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}}).Sign(doc, &Request{
		Manifests: []ManifestSpec{{Id: "mani1", References: []RefSpec{{URI: "#d1"}, {URI: "#d2"}}}},
		Parent:    doc.Root(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&Verifier{Roots: rootsOf(ca)}).Verify(doc, sigEl); err != nil {
		t.Fatalf("verify: %v", err)
	}
	// One SignedInfo reference, of Manifest type.
	sig, err := ParseSignature(sigEl)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig.SignedInfo.References) != 1 || sig.SignedInfo.References[0].Type != ManifestReferenceType {
		t.Fatalf("want one Manifest-typed SignedInfo reference, got %d", len(sig.SignedInfo.References))
	}
	// A ds:Manifest with 2 inner references whose digests were computed.
	objs := childElems(etreeEl(sigEl), NamespaceDS, elemObject)
	if len(objs) != 1 {
		t.Fatalf("want 1 ds:Object, got %d", len(objs))
	}
	manis := childElems(objs[0], NamespaceDS, elemManifest)
	if len(manis) != 1 {
		t.Fatalf("want 1 ds:Manifest, got %d", len(manis))
	}
	innerRefs := childElems(manis[0], NamespaceDS, elemReference)
	if len(innerRefs) != 2 {
		t.Fatalf("want 2 inner references, got %d", len(innerRefs))
	}
	if dv := childElem(innerRefs[0], NamespaceDS, elemDigestValue); dv == nil || dv.Text() == "" {
		t.Error("inner reference digest not computed")
	}
	// The manifest element is signed (via the Manifest reference): tampering it breaks core verify.
	innerRefs[0].SelectAttr(attrURI).Value = "#d2"
	if _, err := (&Verifier{Roots: rootsOf(ca)}).Verify(doc, sigEl); err == nil {
		t.Error("tampering the signed manifest must break core verification")
	}
}
