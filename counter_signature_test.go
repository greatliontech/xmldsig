package xmldsig

import (
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"testing"
	"time"
)

// addCounterSignatureTyped gives parentSigEl's SignatureValue an Id (if absent) and appends a
// countersignature — a ds:Signature whose single reference (with the given refType) digests that
// SignatureValue — inside a new xades:CounterSignature property in the parent's USP.
func addCounterSignatureTyped(t *testing.T, doc *Document, parentSigEl *Element, cert *x509.Certificate, key *rsa.PrivateKey, refType string) *Element {
	t.Helper()
	parentEt := etreeEl(parentSigEl)
	sv := childElem(parentEt, NamespaceDS, elemSignatureValue)
	id := unprefixedAttr(sv, attrID)
	if id == "" {
		pid := unprefixedAttr(parentEt, attrID)
		if pid == "" {
			pid = "p"
		}
		id = "sigval-" + pid
		sv.CreateAttr(attrID, id)
	}
	usp := ensureUnsignedSignatureProperties(findQualifyingProperties(parentEt))
	cs := usp.CreateElement("xades:CounterSignature")
	counter, err := (&Signer{Key: key, Certs: []*x509.Certificate{cert}}).Sign(doc, &Request{
		References: []RefSpec{{
			URI:        "#" + id,
			Type:       refType,
			Transforms: []TransformSpec{{Algorithm: AlgExcC14N}},
		}},
		Parent: wrapEl(cs),
	})
	if err != nil {
		t.Fatalf("countersign: %v", err)
	}
	return counter
}

func addCounterSignature(t *testing.T, doc *Document, parentSigEl *Element, cert *x509.Certificate, key *rsa.PrivateKey) *Element {
	return addCounterSignatureTyped(t, doc, parentSigEl, cert, key, XAdESCounterSignatureType)
}

func counterSignedDoc(t *testing.T) (*Document, *Element, *Element, *x509.CertPool, *x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	parent, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{SigningTime: time.Unix(gSts, 0)}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	counter := addCounterSignature(t, doc, parent, leaf, leafKey)
	return doc, parent, counter, rootsOf(ca), leaf, leafKey
}

func TestCounterSignatureVerify(t *testing.T) {
	doc, parent, counter, roots, _, _ := counterSignedDoc(t)
	v := &Verifier{Roots: roots}
	res, err := v.VerifyCounterSignature(doc, parent, counter)
	if err != nil {
		t.Fatalf("VerifyCounterSignature: %v", err)
	}
	if res == nil || res.SigningCert == nil {
		t.Error("expected a verified countersignature with a signing certificate")
	}
	// Discovery + bulk verification agree.
	if els := CounterSignatureElements(parent); len(els) != 1 || etreeEl(els[0]) != etreeEl(counter) {
		t.Errorf("CounterSignatureElements: got %d, want the one countersignature", len(els))
	}
	all := v.VerifyCounterSignatures(doc, parent)
	if len(all) != 1 || all[0].Err != nil {
		t.Errorf("VerifyCounterSignatures: got %+v", all)
	}
}

func TestCounterSignatureBindingRejectsWrongParent(t *testing.T) {
	// A countersignature of signature A must not be accepted as countersigning a different signature B
	// (a relocation / wrapping attack).
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><a Id="a">x</a><b Id="b">y</b></doc>`)
	signer := &Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{SigningTime: time.Unix(gSts, 0)}}
	parentA, err := signer.SignEnveloped(doc, wrapEl(doc.Etree().Root().SelectElement("a")))
	if err != nil {
		t.Fatal(err)
	}
	etreeEl(parentA).CreateAttr(attrID, "A")
	parentB, err := signer.SignEnveloped(doc, wrapEl(doc.Etree().Root().SelectElement("b")))
	if err != nil {
		t.Fatal(err)
	}
	etreeEl(parentB).CreateAttr(attrID, "B")
	counter := addCounterSignature(t, doc, parentA, leaf, leafKey)
	v := &Verifier{Roots: rootsOf(ca)}
	if _, err := v.VerifyCounterSignature(doc, parentA, counter); err != nil {
		t.Fatalf("countersignature should bind its own parent A: %v", err)
	}
	if _, err := v.VerifyCounterSignature(doc, parentB, counter); !errors.Is(err, ErrCounterSignatureBinding) {
		t.Errorf("countersignature of A must not bind B: got %v", err)
	}
}

func TestCounterSignatureRequiresType(t *testing.T) {
	// A reference resolving to the parent SignatureValue but WITHOUT the CountersignedSignature Type
	// does not count as a binding countersignature.
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	parent, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{SigningTime: time.Unix(gSts, 0)}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	counter := addCounterSignatureTyped(t, doc, parent, leaf, leafKey, "") // no Type
	if _, err := (&Verifier{Roots: rootsOf(ca)}).VerifyCounterSignature(doc, parent, counter); !errors.Is(err, ErrCounterSignatureBinding) {
		t.Errorf("a reference without the CountersignedSignature Type must not bind: got %v", err)
	}
}

func TestCounterSignRoundTrip(t *testing.T) {
	// CounterSign produces a countersignature that VerifyCounterSignature accepts, and leaves the
	// parent signature itself valid (a countersignature is an unsigned property).
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	counterLeaf, counterKey := testLeaf(t, ca, caKey) // a distinct countersigner
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	parent, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{SigningTime: time.Unix(gSts, 0)}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	counter, err := (&Signer{Key: counterKey, Certs: []*x509.Certificate{counterLeaf}}).CounterSign(doc, parent)
	if err != nil {
		t.Fatalf("CounterSign: %v", err)
	}
	v := &Verifier{Roots: rootsOf(ca)}
	res, err := v.VerifyCounterSignature(doc, parent, counter)
	if err != nil {
		t.Fatalf("VerifyCounterSignature: %v", err)
	}
	if !res.SigningCert.Equal(counterLeaf) {
		t.Error("countersignature should be signed by the countersigner's certificate")
	}
	if _, err := v.VerifyXAdES(doc, parent); err != nil {
		t.Errorf("the parent signature must remain valid after countersigning: %v", err)
	}
}

func TestCounterSignRequiresXAdESParent(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	core, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}}).SignEnveloped(doc, doc.Root()) // plain XML-DSig
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}}).CounterSign(doc, core); err == nil {
		t.Error("CounterSign must require a XAdES parent (QualifyingProperties)")
	}
}

func TestVerifyCounterSignaturesMultiple(t *testing.T) {
	// Two countersignatures on one parent — a non-binding one (wrong Type) in document order BEFORE a
	// valid one. VerifyCounterSignatures must report both, per-item, without a failing one aborting the
	// rest.
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	parent, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{SigningTime: time.Unix(gSts, 0)}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	addCounterSignatureTyped(t, doc, parent, leaf, leafKey, "")                        // first: non-binding
	addCounterSignatureTyped(t, doc, parent, leaf, leafKey, XAdESCounterSignatureType) // second: valid

	if els := CounterSignatureElements(parent); len(els) != 2 {
		t.Fatalf("expected 2 countersignatures, got %d", len(els))
	}
	results := (&Verifier{Roots: rootsOf(ca)}).VerifyCounterSignatures(doc, parent)
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d (a failing countersignature must not abort the rest)", len(results))
	}
	if !errors.Is(results[0].Err, ErrCounterSignatureBinding) {
		t.Errorf("the wrong-Type countersignature should report a binding error; got %v", results[0].Err)
	}
	if results[1].Err != nil {
		t.Errorf("the valid countersignature should verify; got %v", results[1].Err)
	}
}

func TestCounterSignatureMalformedParentRejected(t *testing.T) {
	// A parent carrying two ds:SignatureValue elements is a wrapping shape; the binding rejects it
	// rather than silently picking one.
	doc, parent, counter, roots, _, _ := counterSignedDoc(t)
	extra := etreeEl(parent).CreateElement("ds:SignatureValue")
	extra.SetText("AAAA")
	if _, err := (&Verifier{Roots: roots}).VerifyCounterSignature(doc, parent, counter); err == nil {
		t.Error("a parent with two SignatureValue elements must be rejected")
	}
}

func TestCounterSignatureTamperedParentBreaks(t *testing.T) {
	// The countersignature attests to the parent's SignatureValue, so tampering with it breaks the
	// countersignature's digest.
	doc, parent, counter, roots, _, _ := counterSignedDoc(t)
	sv := childElem(etreeEl(parent), NamespaceDS, elemSignatureValue)
	sv.SetText(sv.Text() + "AA") // corrupt the countersigned octets
	if _, err := (&Verifier{Roots: roots}).VerifyCounterSignature(doc, parent, counter); err == nil {
		t.Error("a tampered parent SignatureValue must break the countersignature")
	}
}
