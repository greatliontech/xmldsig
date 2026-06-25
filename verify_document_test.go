package xmldsig

import (
	"crypto/x509"
	"errors"
	"strings"
	"testing"

	"github.com/beevik/etree"
)

func TestVerifyDocument(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	v := &Verifier{Roots: rootsOf(ca)}

	// No root element.
	if _, err := v.VerifyDocument(wrapDoc(etree.NewDocument())); err == nil || !strings.Contains(err.Error(), "no root") {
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

func TestVerifyDocumentRejectsDirectEtreeOverLimit(t *testing.T) {
	doc := overLimitDirectDocument()
	if _, err := (&Verifier{}).VerifyDocument(doc); !errors.Is(err, ErrTraversalLimit) {
		t.Fatalf("VerifyDocument on over-deep direct etree document got %v, want ErrTraversalLimit", err)
	}
}

func TestXAdESEntryPointsRejectDirectEtreeOverLimit(t *testing.T) {
	doc, sigEl := overLimitXAdESDocument()
	if _, err := (&Verifier{}).VerifyXAdES(doc, sigEl); !errors.Is(err, ErrTraversalLimit) {
		t.Fatalf("VerifyXAdES on over-deep direct etree document got %v, want ErrTraversalLimit", err)
	}
	rep := (&Verifier{}).Validate(doc, sigEl, ProcessBasic)
	if rep.Indication != Failed || rep.SubIndication != FormatFailure || !strings.Contains(rep.Detail, ErrTraversalLimit.Error()) {
		t.Fatalf("Validate on over-deep direct etree document got %s/%s (%q), want FAILED/FORMAT_FAILURE with ErrTraversalLimit", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

func overLimitDirectDocument() *Document {
	doc := etree.NewDocument()
	root := etree.NewElement("a")
	doc.SetRoot(root)
	cur := root
	for range 5001 {
		next := etree.NewElement("a")
		cur.AddChild(next)
		cur = next
	}
	return wrapDoc(doc)
}

func overLimitXAdESDocument() (*Document, *Element) {
	doc := etree.NewDocument()
	root := etree.NewElement("doc")
	root.CreateAttr("xmlns:ds", NamespaceDS)
	root.CreateAttr("xmlns:xades", NamespaceXAdES)
	doc.SetRoot(root)
	sigEl := root.CreateElement("ds:Signature")
	obj := sigEl.CreateElement("ds:Object")
	qp := obj.CreateElement("xades:QualifyingProperties")
	usp := qp.CreateElement("xades:UnsignedProperties").CreateElement("xades:UnsignedSignatureProperties")
	certValues := usp.CreateElement("xades:CertificateValues")
	certValues.CreateElement("xades:EncapsulatedX509Certificate").SetText("not base64")
	cur := root
	for range 5001 {
		next := etree.NewElement("a")
		cur.AddChild(next)
		cur = next
	}
	return wrapDoc(doc), wrapEl(sigEl)
}
