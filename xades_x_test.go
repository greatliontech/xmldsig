package xmldsig

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/beevik/etree"
)

// buildCTSignature signs BES, then adds T (SignatureTimeStamp) and C (cert/revocation refs),
// returning the signature ready for an X timestamp.
func buildCTSignature(t *testing.T, tsa *testTSA) (*etree.Document, *etree.Element, *x509.CertPool) {
	t.Helper()
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	crlDER := testCRL(t, ca, caKey)

	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).
		SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	if err := Extend(doc, sigEl, LevelC, ExtendOptions{CompleteRefs: &CompleteRefs{
		Certificates: []*x509.Certificate{ca},
		CRLs:         [][]byte{crlDER},
	}}); err != nil {
		t.Fatal(err)
	}
	return doc, sigEl, rootsOf(ca)
}

func TestXAdESExtendXSigAndRefs(t *testing.T) {
	tsa := newTestTSA(t)
	doc, sigEl, roots := buildCTSignature(t, tsa)
	if err := Extend(doc, sigEl, LevelX, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatalf("extend X: %v", err)
	}
	res, err := (&Verifier{Roots: roots, TSARoots: tsa.roots}).VerifyXAdES(doc, sigEl)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(res.XTimeStamps) != 1 {
		t.Errorf("XTimeStamps = %d, want 1", len(res.XTimeStamps))
	}
	if len(res.SignatureTimeStamps) != 1 {
		t.Errorf("SignatureTimeStamps = %d, want 1 (T preserved)", len(res.SignatureTimeStamps))
	}
}

func TestXAdESXTimeStampCoversReferences(t *testing.T) {
	// INV-TS-IMPRINT (X): the SigAndRefsTimeStamp imprint covers the C references, so tampering a
	// CompleteCertificateRefs digest after X-timestamping must be detected — even though the refs
	// are unsigned and core verification still passes.
	tsa := newTestTSA(t)
	doc, sigEl, roots := buildCTSignature(t, tsa)
	if err := Extend(doc, sigEl, LevelX, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}

	usp := xadesChild(xadesChild(findQualifyingProperties(sigEl), "UnsignedProperties"), "UnsignedSignatureProperties")
	cert := xadesChild(xadesChild(xadesChild(usp, "CompleteCertificateRefs"), "CertRefs"), "Cert")
	dv := childElem(xadesChild(cert, "CertDigest"), NamespaceDS, elemDigestValue)
	dv.SetText(base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")))

	// Core verification still passes (the refs are unsigned)...
	if _, err := (&Verifier{Roots: roots}).Verify(doc, sigEl); err != nil {
		t.Fatalf("core verify should still pass: %v", err)
	}
	// ...but the X timestamp imprint no longer matches.
	_, err := (&Verifier{Roots: roots, TSARoots: tsa.roots}).VerifyXAdES(doc, sigEl)
	if !errors.Is(err, ErrTimestampImprintMismatch) {
		t.Errorf("want ErrTimestampImprintMismatch after tampering a covered ref, got %v", err)
	}
}

func TestXAdESExtendXRefsOnly(t *testing.T) {
	tsa := newTestTSA(t)
	doc, sigEl, roots := buildCTSignature(t, tsa)
	if err := Extend(doc, sigEl, LevelX, ExtendOptions{TSA: tsa, XTimeStamp: XRefsOnly}); err != nil {
		t.Fatal(err)
	}
	usp := xadesChild(xadesChild(findQualifyingProperties(sigEl), "UnsignedProperties"), "UnsignedSignatureProperties")
	if xadesChild(usp, "RefsOnlyTimeStamp") == nil {
		t.Fatal("RefsOnlyTimeStamp not emitted")
	}
	res, err := (&Verifier{Roots: roots, TSARoots: tsa.roots}).VerifyXAdES(doc, sigEl)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(res.XTimeStamps) != 1 {
		t.Errorf("XTimeStamps = %d, want 1", len(res.XTimeStamps))
	}
}

func TestXAdESXTimeStampStopsAtItself(t *testing.T) {
	// An X timestamp covers only properties BEFORE it (document order). Adding a covered property
	// (a second SignatureTimeStamp) AFTER the X timestamp must not retroactively invalidate it.
	tsa := newTestTSA(t)
	doc, sigEl, roots := buildCTSignature(t, tsa)
	if err := Extend(doc, sigEl, LevelX, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	// A second SignatureTimeStamp, appended after the X timestamp.
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	if _, err := (&Verifier{Roots: roots, TSARoots: tsa.roots}).VerifyXAdES(doc, sigEl); err != nil {
		t.Errorf("X timestamp invalidated by a property added after it: %v", err)
	}
}

func TestXAdESRefsOnlyCoversReferences(t *testing.T) {
	// A RefsOnlyTimeStamp must bind the references too: tampering a covered ref must be detected.
	tsa := newTestTSA(t)
	doc, sigEl, roots := buildCTSignature(t, tsa)
	if err := Extend(doc, sigEl, LevelX, ExtendOptions{TSA: tsa, XTimeStamp: XRefsOnly}); err != nil {
		t.Fatal(err)
	}
	usp := xadesChild(xadesChild(findQualifyingProperties(sigEl), "UnsignedProperties"), "UnsignedSignatureProperties")
	cert := xadesChild(xadesChild(xadesChild(usp, "CompleteCertificateRefs"), "CertRefs"), "Cert")
	childElem(xadesChild(cert, "CertDigest"), NamespaceDS, elemDigestValue).
		SetText(base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")))
	if _, err := (&Verifier{Roots: roots, TSARoots: tsa.roots}).VerifyXAdES(doc, sigEl); !errors.Is(err, ErrTimestampImprintMismatch) {
		t.Errorf("RefsOnlyTimeStamp did not detect a tampered reference, got %v", err)
	}
}

func TestXAdESExtendXRequiresReferences(t *testing.T) {
	// X timestamps bind the C references; extending to X before C (no references) must error
	// rather than timestamp an empty imprint.
	tsa := newTestTSA(t)
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, _ := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).
		SignEnveloped(doc, doc.Root())
	_ = caKey
	if err := Extend(doc, sigEl, LevelX, ExtendOptions{TSA: tsa, XTimeStamp: XRefsOnly}); err == nil {
		t.Error("LevelX without prior references should error")
	}
	if err := Extend(doc, sigEl, LevelX, ExtendOptions{TSA: tsa}); err == nil {
		t.Error("LevelX (SigAndRefs) without prior references should error")
	}
}

func TestXAdESExtendXRequiresTSA(t *testing.T) {
	tsa := newTestTSA(t)
	doc, sigEl, _ := buildCTSignature(t, tsa)
	if err := Extend(doc, sigEl, LevelX, ExtendOptions{}); err == nil {
		t.Error("LevelX without a TSA should error")
	}
}
