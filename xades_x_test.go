package xmldsig

import (
	"crypto"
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

// addCompleteCertificateRefsV2 appends a minimal xadesv141:CompleteCertificateRefsV2 property (the V2
// reference form the V2 X-timestamps cover) to the UnsignedSignatureProperties, returning its
// tamperable content element.
func addCompleteCertificateRefsV2(usp *etree.Element) *etree.Element {
	ccr2 := usp.CreateElement("xadesv141:CompleteCertificateRefsV2")
	ccr2.CreateAttr("xmlns:xadesv141", NamespaceXAdES141)
	certRefs := ccr2.CreateElement("xades:CertRefs")
	certRefs.SetText("v2-cert-ref-data")
	return certRefs
}

func TestXAdESExtendXSigAndRefsV2(t *testing.T) {
	tsa := newTestTSA(t)
	doc, sigEl, roots := buildCTSignature(t, tsa)
	if err := Extend(doc, sigEl, LevelX, ExtendOptions{TSA: tsa, UseV2: true}); err != nil {
		t.Fatalf("extend X V2: %v", err)
	}
	usp := xadesChild(xadesChild(findQualifyingProperties(sigEl), "UnsignedProperties"), "UnsignedSignatureProperties")
	v2 := xadesChild(usp, "SigAndRefsTimeStampV2")
	if v2 == nil || v2.NamespaceURI() != NamespaceXAdES141 {
		t.Fatalf("expected a SigAndRefsTimeStampV2 in the v1.4.1 namespace, got %v", v2)
	}
	if xadesChild(usp, "SigAndRefsTimeStamp") != nil {
		t.Error("the V1 SigAndRefsTimeStamp must not be emitted for XUseV2")
	}
	res, err := (&Verifier{Roots: roots, TSARoots: tsa.roots}).VerifyXAdES(doc, sigEl)
	if err != nil {
		t.Fatalf("verify V2: %v", err)
	}
	if len(res.XTimeStamps) != 1 {
		t.Errorf("XTimeStamps = %d, want 1", len(res.XTimeStamps))
	}
}

func TestXAdESXTimeStampV2CoversV2CertRefs(t *testing.T) {
	// The V2 X-timestamp covers the V2 reference property CompleteCertificateRefsV2 (not the V1
	// CompleteCertificateRefs). Tampering the covered V2 cert refs after timestamping must be
	// detected — this also proves the V2 covered set (not the V1 one) drives the imprint.
	tsa := newTestTSA(t)
	doc, sigEl, roots := buildCTSignature(t, tsa)
	usp := xadesChild(xadesChild(findQualifyingProperties(sigEl), "UnsignedProperties"), "UnsignedSignatureProperties")
	certRefs := addCompleteCertificateRefsV2(usp)
	if err := Extend(doc, sigEl, LevelX, ExtendOptions{TSA: tsa, UseV2: true}); err != nil {
		t.Fatalf("extend X V2: %v", err)
	}
	v := &Verifier{Roots: roots, TSARoots: tsa.roots}
	if _, err := v.VerifyXAdES(doc, sigEl); err != nil {
		t.Fatalf("verify V2: %v", err)
	}
	certRefs.SetText("TAMPERED")
	if _, err := v.VerifyXAdES(doc, sigEl); !errors.Is(err, ErrTimestampImprintMismatch) {
		t.Errorf("tampering the covered CompleteCertificateRefsV2 must break the V2 timestamp; got %v", err)
	}
}

func TestXAdESExtendXRefsOnlyV2(t *testing.T) {
	tsa := newTestTSA(t)
	doc, sigEl, roots := buildCTSignature(t, tsa)
	usp := xadesChild(xadesChild(findQualifyingProperties(sigEl), "UnsignedProperties"), "UnsignedSignatureProperties")
	certRefs := addCompleteCertificateRefsV2(usp)
	if err := Extend(doc, sigEl, LevelX, ExtendOptions{TSA: tsa, XTimeStamp: XRefsOnly, UseV2: true}); err != nil {
		t.Fatalf("extend X RefsOnly V2: %v", err)
	}
	if xadesChild(usp, "RefsOnlyTimeStampV2") == nil {
		t.Fatal("RefsOnlyTimeStampV2 not emitted")
	}
	v := &Verifier{Roots: roots, TSARoots: tsa.roots}
	if _, err := v.VerifyXAdES(doc, sigEl); err != nil {
		t.Fatalf("verify RefsOnly V2: %v", err)
	}
	certRefs.SetText("TAMPERED")
	if _, err := v.VerifyXAdES(doc, sigEl); !errors.Is(err, ErrTimestampImprintMismatch) {
		t.Errorf("RefsOnlyTimeStampV2 did not detect a tampered V2 reference, got %v", err)
	}
}

func TestXAdESExtendCXV2RoundTrip(t *testing.T) {
	// A full V2 C+X round-trip producible by the library: LevelC with UseV2 emits
	// CompleteCertificateRefsV2 (not the V1 form), and the V2 SigAndRefsTimeStampV2 covers it.
	tsa := newTestTSA(t)
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	crlDER := testCRL(t, ca, caKey)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	if err := Extend(doc, sigEl, LevelC, ExtendOptions{UseV2: true, CompleteRefs: &CompleteRefs{
		Certificates: []*x509.Certificate{ca}, CRLs: [][]byte{crlDER},
	}}); err != nil {
		t.Fatalf("extend C V2: %v", err)
	}
	usp := xadesChild(xadesChild(findQualifyingProperties(sigEl), "UnsignedProperties"), "UnsignedSignatureProperties")
	ccr2 := xadesChild(usp, "CompleteCertificateRefsV2")
	if ccr2 == nil || ccr2.NamespaceURI() != NamespaceXAdES141 {
		t.Fatalf("expected CompleteCertificateRefsV2 in the v1.4.1 namespace, got %v", ccr2)
	}
	if xadesChild(usp, "CompleteCertificateRefs") != nil {
		t.Error("the V1 CompleteCertificateRefs must not be emitted for UseV2")
	}
	if xadesChild(xadesChild(xadesChild(ccr2, "CertRefs"), "Cert"), "IssuerSerialV2") == nil {
		t.Error("V2 cert refs must use IssuerSerialV2")
	}
	if err := Extend(doc, sigEl, LevelX, ExtendOptions{TSA: tsa, UseV2: true}); err != nil {
		t.Fatalf("extend X V2: %v", err)
	}
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots}
	res, err := v.VerifyXAdES(doc, sigEl)
	if err != nil {
		t.Fatalf("verify V2 C+X: %v", err)
	}
	if len(res.XTimeStamps) != 1 || len(res.CertificateRefs) == 0 {
		t.Errorf("XTimeStamps=%d CertificateRefs=%d, want 1 and >0", len(res.XTimeStamps), len(res.CertificateRefs))
	}
	// Tampering the (covered) V2 cert ref digest breaks the V2 X-timestamp.
	cert := xadesChild(xadesChild(ccr2, "CertRefs"), "Cert")
	childElem(xadesChild(cert, "CertDigest"), NamespaceDS, elemDigestValue).
		SetText(base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")))
	if _, err := v.VerifyXAdES(doc, sigEl); !errors.Is(err, ErrTimestampImprintMismatch) {
		t.Errorf("tampering the covered V2 cert ref must break the V2 X-timestamp; got %v", err)
	}
}

func TestXAdESSigAndRefsTimeStampV2Distributed(t *testing.T) {
	// A distributed-case SigAndRefsTimeStampV2 (§A.1.5.1.3): step 5 is driven by Include elements, here
	// referencing the covered reference properties in REVERSED document order, so the distributed
	// imprint differs from the implicit one and validates only via the Include-driven path.
	tsa := newTestTSA(t)
	doc, sigEl, roots := buildCTSignature(t, tsa) // has SignatureTimeStamp + CompleteCertificateRefs + CompleteRevocationRefs
	usp := xadesChild(xadesChild(findQualifyingProperties(sigEl), "UnsignedProperties"), "UnsignedSignatureProperties")
	// Give two covered properties Ids (the V2 covered set includes CompleteRevocationRefs; add a V2
	// cert refs and use the revocation refs as the second covered property).
	certRefs := addCompleteCertificateRefsV2(usp)
	certRefs.Parent().CreateAttr(attrID, "ccr2") // the CompleteCertificateRefsV2 element
	xadesChild(usp, "CompleteRevocationRefs").CreateAttr(attrID, "crr")

	sig, err := ParseSignature(sigEl)
	if err != nil {
		t.Fatal(err)
	}
	// Build the V2 X-timestamp without Includes first → implicit imprint, for the differential.
	ts := etree.NewElement("xadesv141:SigAndRefsTimeStampV2")
	ts.CreateAttr("xmlns:xadesv141", NamespaceXAdES141)
	ts.CreateElement("ds:CanonicalizationMethod").CreateAttr(attrAlgorithm, string(AlgExcC14N))
	enc := ts.CreateElement("xades:EncapsulatedTimeStamp")
	usp.AddChild(ts)
	implicit, err := sigAndRefsTimeStampInput(doc, sig, usp, ts, AlgExcC14N, nil, sigAndRefsV2Covered, defaultIDAttrs)
	if err != nil {
		t.Fatal(err)
	}
	// Add Includes (reversed: crr then ccr2) → distributed imprint.
	inc1 := etree.NewElement("xades:Include")
	inc1.CreateAttr(attrURI, "#ccr2")
	inc2 := etree.NewElement("xades:Include")
	inc2.CreateAttr(attrURI, "#crr")
	ts.InsertChildAt(0, inc1)
	ts.InsertChildAt(0, inc2)
	input, err := sigAndRefsTimeStampInput(doc, sig, usp, ts, AlgExcC14N, nil, sigAndRefsV2Covered, defaultIDAttrs)
	if err != nil {
		t.Fatalf("distributed imprint: %v", err)
	}
	if string(input) == string(implicit) {
		t.Fatal("distributed and implicit imprints coincide; the test does not exercise the Include path")
	}
	token, err := tsa.Timestamp(t.Context(), input, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	enc.SetText(base64.StdEncoding.EncodeToString(token))
	if _, err := (&Verifier{Roots: roots, TSARoots: tsa.roots}).VerifyXAdES(doc, sigEl); err != nil {
		t.Fatalf("distributed SigAndRefsTimeStampV2 should validate: %v", err)
	}
}
