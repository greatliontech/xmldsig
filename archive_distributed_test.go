package xmldsig

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"testing"
	"time"

	"github.com/beevik/etree"
)

// TestArchiveTimeStampDistributed builds a distributed-case ArchiveTimeStamp (EN 319 132-1 §5.5.2.4):
// its imprint's step 5 is driven by Include elements referencing specific unsigned properties, here in
// REVERSED document order. The distributed imprint therefore differs from the not-distributed
// (implicit) one, so a token over it validates only when the Include-driven path is used.
func TestArchiveTimeStampDistributed(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	_ = caKey
	tsa := newTestTSA(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{SigningTime: time.Unix(gSts, 0)}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	// Two SignatureTimeStamps with distinct generation times ⇒ distinct canonical forms.
	tsa.now = time.Unix(1600000000, 0)
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	tsa.now = time.Unix(1600000001, 0)
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	qp := findQualifyingProperties(sigEl)
	usp := xadesChild(xadesChild(qp, "UnsignedProperties"), "UnsignedSignatureProperties")
	sts := xadesChildren(usp, "SignatureTimeStamp")
	if len(sts) != 2 {
		t.Fatalf("expected 2 SignatureTimeStamps, got %d", len(sts))
	}
	sts[0].CreateAttr(attrID, "p1")
	sts[1].CreateAttr(attrID, "p2")

	sig, err := ParseSignature(sigEl)
	if err != nil {
		t.Fatal(err)
	}

	// Build the ArchiveTimeStamp WITHOUT Include elements first, and compute the not-distributed
	// (implicit, document-order p1,p2) imprint for the differential check.
	ats := etree.NewElement("xadesv141:ArchiveTimeStamp")
	ats.CreateAttr("xmlns:xadesv141", NamespaceXAdES141)
	ats.CreateElement("ds:CanonicalizationMethod").CreateAttr(attrAlgorithm, string(AlgExcC14N))
	enc := ats.CreateElement("xades:EncapsulatedTimeStamp")
	usp.AddChild(ats)
	implicit, err := archiveTimeStampInput(doc, sig, qp, usp, ats, AlgExcC14N, nil, defaultIDAttrs)
	if err != nil {
		t.Fatal(err)
	}

	// Now add the Include elements (reversed: p2 then p1) at the front and compute the distributed
	// imprint (order p2,p1).
	inc2 := etree.NewElement("xades:Include")
	inc2.CreateAttr(attrURI, "#p2")
	inc1 := etree.NewElement("xades:Include")
	inc1.CreateAttr(attrURI, "#p1")
	ats.InsertChildAt(0, inc1)
	ats.InsertChildAt(0, inc2)
	input, err := archiveTimeStampInput(doc, sig, qp, usp, ats, AlgExcC14N, nil, defaultIDAttrs)
	if err != nil {
		t.Fatalf("archiveTimeStampInput (distributed): %v", err)
	}
	if string(input) == string(implicit) {
		t.Fatal("distributed and implicit imprints coincide; the test does not exercise the Include path")
	}

	tsa.now = time.Unix(1600000002, 0)
	token, err := tsa.Timestamp(context.Background(), input, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	enc.SetText(base64.StdEncoding.EncodeToString(token))

	res, err := (&Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots}).VerifyXAdES(doc, sigEl)
	if err != nil {
		t.Fatalf("distributed ArchiveTimeStamp should validate: %v", err)
	}
	if len(res.ArchiveTimeStamps) != 1 {
		t.Errorf("expected 1 validated archive timestamp, got %d", len(res.ArchiveTimeStamps))
	}
}

func TestArchiveTimeStampDistributedDanglingInclude(t *testing.T) {
	// An Include referencing a non-existent property must be a hard error — never a fall-back to
	// canonicalizing the whole document (which a nil apex would do).
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	_ = caKey
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{SigningTime: time.Unix(gSts, 0)}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	_ = ca
	qp := findQualifyingProperties(sigEl)
	usp := ensureUnsignedSignatureProperties(qp)
	ats := etree.NewElement("xadesv141:ArchiveTimeStamp")
	ats.CreateAttr("xmlns:xadesv141", NamespaceXAdES141)
	ats.CreateElement("xades:Include").CreateAttr(attrURI, "#missing")
	ats.CreateElement("ds:CanonicalizationMethod").CreateAttr(attrAlgorithm, string(AlgExcC14N))
	ats.CreateElement("xades:EncapsulatedTimeStamp")
	usp.AddChild(ats)
	sig, err := ParseSignature(sigEl)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := archiveTimeStampInput(doc, sig, qp, usp, ats, AlgExcC14N, nil, defaultIDAttrs); err == nil {
		t.Error("an ArchiveTimeStamp Include referencing a missing element must error")
	}
}
