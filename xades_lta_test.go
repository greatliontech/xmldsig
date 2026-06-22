package xmldsig

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/beevik/etree"
)

// ltaSigner produces a B-T signature (SignatureTimeStamp present) ready to extend to B-LTA, plus
// the TSA and the material for TimeStampValidationData.
func ltaSigner(t *testing.T) (doc *etree.Document, sigEl *etree.Element, roots *x509.CertPool, tsa *testTSA, ca, leaf *x509.Certificate, crlDER, ocspDER []byte) {
	t.Helper()
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	roots = rootsOf(ca)
	tsa = newTestTSA(t)
	crlDER = testCRL(t, ca, caKey)
	ocspDER = testOCSP(t, ca, caKey, leaf.SerialNumber)
	doc = parseDoc(t, `<doc><content>x</content></doc>`)
	var err error
	sigEl, err = (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).
		SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatalf("extend T: %v", err)
	}
	return doc, sigEl, roots, tsa, ca, leaf, crlDER, ocspDER
}

func TestXAdESExtendLTARoundTrip(t *testing.T) {
	doc, sigEl, roots, tsa, ca, _, crlDER, ocspDER := ltaSigner(t)

	// Embed B-LT signer values and B-LTA timestamp-validation values, then the archive timestamp.
	if err := Extend(doc, sigEl, LevelLT, ExtendOptions{ValidationData: &ValidationData{Certificates: []*x509.Certificate{ca}}}); err != nil {
		t.Fatal(err)
	}
	opts := ExtendOptions{TSA: tsa, TimeStampValidationData: &ValidationData{
		Certificates: []*x509.Certificate{tsa.caCert, tsa.cert}, CRLs: [][]byte{crlDER}, OCSPResponses: [][]byte{ocspDER},
	}}
	if err := Extend(doc, sigEl, LevelLTA, opts); err != nil {
		t.Fatalf("extend LTA: %v", err)
	}

	// The archive timestamp covers ds:KeyInfo (step 4) — make sure the signature actually has one,
	// so that branch is exercised.
	if childElem(sigEl, NamespaceDS, elemKeyInfo) == nil {
		t.Fatal("test signature has no KeyInfo; the ArchiveTimeStamp KeyInfo step would be untested")
	}
	if _, err := (&Verifier{Roots: roots}).Verify(doc, sigEl); err != nil {
		t.Fatalf("core verify after LTA: %v", err)
	}

	res, err := (&Verifier{Roots: roots, TSARoots: tsa.roots}).VerifyXAdES(doc, sigEl)
	if err != nil {
		t.Fatalf("verify B-LTA: %v", err)
	}
	if len(res.ArchiveTimeStamps) != 1 {
		t.Fatalf("ArchiveTimeStamps = %d, want 1", len(res.ArchiveTimeStamps))
	}
	if !res.ArchiveTimeStamps[0].Time.Equal(tsa.now) {
		t.Errorf("archive timestamp time = %v, want %v", res.ArchiveTimeStamps[0].Time, tsa.now)
	}
	if len(res.TimeStampValidationData) != 1 || len(res.TimeStampValidationData[0].Certificates) != 2 {
		t.Fatalf("TimeStampValidationData not parsed: %+v", res.TimeStampValidationData)
	}
}

func TestArchiveTimeStampInputComposition(t *testing.T) {
	// White-box teeth for §5.5.2.3 steps 3 and 4: every reference's processed octets must appear
	// (step 3, presence), and the canonicalized SignedInfo/SignatureValue/KeyInfo must appear at
	// strictly increasing offsets (step 4, presence AND order). These steps are redundant with core
	// verification for tamper detection (any tamper they'd catch already breaks a reference digest
	// or the signature), so a tamper test cannot isolate them — but omitting or reordering them
	// silently makes the archive timestamp non-interoperable, which this pins. (No external XAdES
	// oracle — xmlsec1 — is installed for a true differential.)
	doc, sigEl, _, _, _, _, _, _ := ltaSigner(t)
	sig, err := ParseSignature(sigEl)
	if err != nil {
		t.Fatal(err)
	}
	qp := findQualifyingProperties(sigEl)
	usp := ensureUnsignedSignatureProperties(qp)
	input, err := archiveTimeStampInput(doc, sig, qp, usp, nil, AlgExcC14N, nil, defaultIDAttrs)
	if err != nil {
		t.Fatal(err)
	}

	for _, ref := range sig.SignedInfo.References { // step 3
		oct, err := referenceDigestInput(ref, doc, defaultIDAttrs)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(input, oct) {
			t.Errorf("imprint missing processed octets of reference %q", ref.URI)
		}
	}

	// Step 4 must contribute SignedInfo, then SignatureValue, then KeyInfo — pin both presence and
	// relative order by asserting their canonicalized octets appear at strictly increasing offsets.
	keyInfo := childElem(sigEl, NamespaceDS, elemKeyInfo)
	step4 := []struct {
		name string
		el   *etree.Element
	}{{"SignedInfo", sig.SignedInfo.El}, {"SignatureValue", sig.SigValueEl}, {"KeyInfo", keyInfo}}
	prev := -1
	for _, s := range step4 {
		if s.el == nil {
			t.Fatalf("%s absent in fixture; cannot pin its coverage", s.name)
		}
		c, err := canonicalizeNodeSet(&nodeSet{doc: doc, apex: s.el}, AlgExcC14N, nil)
		if err != nil {
			t.Fatal(err)
		}
		at := bytes.Index(input, c)
		if at < 0 {
			t.Errorf("imprint missing canonicalized %s", s.name)
			continue
		}
		if at <= prev {
			t.Errorf("imprint has %s out of order (offset %d, previous %d)", s.name, at, prev)
		}
		prev = at
	}
}

func TestXAdESArchiveTimeStampImprintMismatch(t *testing.T) {
	// INV-TS-IMPRINT: an ArchiveTimeStamp whose token imprints octets other than the prescribed
	// §5.5.2.3 stream must be rejected even though it is CMS-valid and the core signature verifies.
	doc, sigEl, roots, tsa, _, _, _, _ := ltaSigner(t)

	token, err := tsa.Timestamp(context.Background(), []byte("not the archive imprint"), crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	ensureUnsignedSignatureProperties(findQualifyingProperties(sigEl)).
		AddChild(buildArchiveTimeStamp(AlgExcC14N, token))

	if _, err := (&Verifier{Roots: roots}).Verify(doc, sigEl); err != nil {
		t.Fatalf("core verify should still pass: %v", err)
	}
	if _, err := (&Verifier{Roots: roots, TSARoots: tsa.roots}).VerifyXAdES(doc, sigEl); !errors.Is(err, ErrTimestampImprintMismatch) {
		t.Errorf("want ErrTimestampImprintMismatch, got %v", err)
	}
}

func TestXAdESArchiveTimeStampChaining(t *testing.T) {
	// Each archive timestamp covers the properties (and earlier archive timestamps) before it. Two
	// stacked archive timestamps must BOTH validate — which they only do if verification rebuilds
	// each one's imprint over the prefix ending at that timestamp (not the whole, post-second set).
	doc, sigEl, roots, tsa, _, _, _, _ := ltaSigner(t)
	for i := 0; i < 2; i++ {
		if err := Extend(doc, sigEl, LevelLTA, ExtendOptions{TSA: tsa}); err != nil {
			t.Fatalf("extend LTA #%d: %v", i+1, err)
		}
	}
	res, err := (&Verifier{Roots: roots, TSARoots: tsa.roots}).VerifyXAdES(doc, sigEl)
	if err != nil {
		t.Fatalf("verify chained B-LTA: %v", err)
	}
	if len(res.ArchiveTimeStamps) != 2 {
		t.Fatalf("ArchiveTimeStamps = %d, want 2", len(res.ArchiveTimeStamps))
	}
	// The result must be in chain (document) order: the inner archive timestamp first. Each one's
	// imprint already differs (the second covers a SignatureTimeStamp + the first archive timestamp;
	// the first covers only the SignatureTimeStamp), so verification passing proves the per-stamp
	// prefix cut; this pins that the exposed slice is ordered too.
	order := map[*etree.Element]int{}
	for i, c := range ltUSP(t, sigEl).ChildElements() {
		order[c] = i
	}
	if order[res.ArchiveTimeStamps[0].Element] >= order[res.ArchiveTimeStamps[1].Element] {
		t.Error("ArchiveTimeStamps not in document (chain) order")
	}
}

func TestXAdESArchiveTimeStampCoversUnsignedProperty(t *testing.T) {
	// Step 5: the imprint covers every UnsignedSignatureProperties child before the timestamp.
	// Substituting an embedded CertificateValues certificate (still well-formed, no C refs to fail)
	// after the archive timestamp must break it.
	doc, sigEl, roots, tsa, ca, leaf, _, _ := ltaSigner(t)
	if err := Extend(doc, sigEl, LevelLT, ExtendOptions{ValidationData: &ValidationData{Certificates: []*x509.Certificate{ca}}}); err != nil {
		t.Fatal(err)
	}
	if err := Extend(doc, sigEl, LevelLTA, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	if _, err := (&Verifier{Roots: roots, TSARoots: tsa.roots}).VerifyXAdES(doc, sigEl); err != nil {
		t.Fatalf("pre-tamper verify: %v", err)
	}

	usp := ltUSP(t, sigEl)
	cv := xadesChild(usp, "CertificateValues")
	xadesChild(cv, "EncapsulatedX509Certificate").SetText(base64.StdEncoding.EncodeToString(leaf.Raw))

	if _, err := (&Verifier{Roots: roots, TSARoots: tsa.roots}).VerifyXAdES(doc, sigEl); !errors.Is(err, ErrTimestampImprintMismatch) {
		t.Errorf("swapping a covered CertificateValues cert should break the archive timestamp; got %v", err)
	}
}

func TestXAdESArchiveTimeStampCoversObject(t *testing.T) {
	// Step 6: the imprint covers every ds:Object except the QualifyingProperties one. Tampering an
	// unreferenced ds:Object after the archive timestamp must break it (core verify is unaffected,
	// since the object is not referenced by ds:SignedInfo).
	doc, sigEl, roots, tsa, _, _, _, _ := ltaSigner(t)
	obj := sigEl.CreateElement("ds:Object")
	obj.CreateAttr(attrID, "extra-obj")
	obj.SetText("original payload")

	if err := Extend(doc, sigEl, LevelLTA, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	if _, err := (&Verifier{Roots: roots, TSARoots: tsa.roots}).VerifyXAdES(doc, sigEl); err != nil {
		t.Fatalf("pre-tamper verify: %v", err)
	}

	obj.SetText("tampered payload")
	if _, err := (&Verifier{Roots: roots}).Verify(doc, sigEl); err != nil {
		t.Fatalf("core verify must be unaffected by an unreferenced object: %v", err)
	}
	if _, err := (&Verifier{Roots: roots, TSARoots: tsa.roots}).VerifyXAdES(doc, sigEl); !errors.Is(err, ErrTimestampImprintMismatch) {
		t.Errorf("tampering a covered ds:Object should break the archive timestamp; got %v", err)
	}
}
