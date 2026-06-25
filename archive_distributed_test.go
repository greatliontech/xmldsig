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
	if err := ExtendT(doc, sigEl, tsa, ExtendTOptions{}); err != nil {
		t.Fatal(err)
	}
	tsa.now = time.Unix(1600000001, 0)
	if err := ExtendT(doc, sigEl, tsa, ExtendTOptions{}); err != nil {
		t.Fatal(err)
	}
	qp := findQualifyingProperties(etreeEl(sigEl))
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
	implicit, err := archiveTimeStampInput(etreeDoc(doc), sig, qp, usp, ats, AlgExcC14N, nil, defaultIDAttrs)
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
	input, err := archiveTimeStampInput(etreeDoc(doc), sig, qp, usp, ats, AlgExcC14N, nil, defaultIDAttrs)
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

func TestBuildLTAContextDistributedArchiveNoObjectPOE(t *testing.T) {
	// SAFETY (§5.6.2.3): a DISTRIBUTED ArchiveTimeStamp (one carrying xades:Include elements) covers only
	// the Include-referenced subset, so it must NOT grant a POE to an object it does not cover. Here the
	// archive timestamp's Include references only the SignatureTimeStamp (#ts1), omitting the embedded
	// RevocationValues — whose CRL must therefore keep its current-time POE, not the (earlier) archive
	// timestamp generation time. Back-dating it would let a "good" CRL that did not exist during the
	// certificate's validity drive a false recovery.
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	tsa := newTestTSA(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{SigningTime: time.Unix(gSts, 0)}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	crlDER := revokingCRL(t, ca, caKey, time.Unix(crlThis, 0), time.Unix(revFuture, 0))
	extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{crlDER}})
	tsa.now = time.Unix(gSts, 0)
	if err := ExtendT(doc, sigEl, tsa, ExtendTOptions{}); err != nil {
		t.Fatal(err)
	}
	qp := findQualifyingProperties(etreeEl(sigEl))
	usp := xadesChild(xadesChild(qp, "UnsignedProperties"), "UnsignedSignatureProperties")
	xadesChildren(usp, "SignatureTimeStamp")[0].CreateAttr(attrID, "ts1")

	sig, err := ParseSignature(sigEl)
	if err != nil {
		t.Fatal(err)
	}
	ats := etree.NewElement("xadesv141:ArchiveTimeStamp")
	ats.CreateAttr("xmlns:xadesv141", NamespaceXAdES141)
	ats.CreateElement("ds:CanonicalizationMethod").CreateAttr(attrAlgorithm, string(AlgExcC14N))
	inc := etree.NewElement("xades:Include")
	inc.CreateAttr(attrURI, "#ts1")
	ats.InsertChildAt(0, inc)
	enc := ats.CreateElement("xades:EncapsulatedTimeStamp")
	usp.AddChild(ats)
	input, err := archiveTimeStampInput(etreeDoc(doc), sig, qp, usp, ats, AlgExcC14N, nil, defaultIDAttrs)
	if err != nil {
		t.Fatal(err)
	}
	tsa.now = time.Unix(gAts, 0)
	token, err := tsa.Timestamp(context.Background(), input, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	enc.SetText(base64.StdEncoding.EncodeToString(token))

	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Now: fixedNow(tNow)}
	ctx, ok := v.buildLTAContext(etreeDoc(doc), etreeEl(sigEl))
	if !ok {
		t.Fatal("buildLTAContext: not ok")
	}
	crl, err := x509.ParseRevocationList(crlDER)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := ctx.poe.poe(crl.Raw)
	if !ok {
		t.Fatal("CRL has no POE")
	}
	if !got.Equal(time.Unix(tNow, 0)) {
		t.Errorf("CRL POE = %v, want current time %v (a distributed archive timestamp must not back-date an object it does not cover)", got, time.Unix(tNow, 0))
	}
}

func TestBuildLTAContextDistributedArchiveIncludedObjectPOE(t *testing.T) {
	// §5.5.2.4 / §5.6.2.3: a DISTRIBUTED ArchiveTimeStamp grants a POE to the cert/CRL/OCSP objects within
	// the elements its Include list references. Here the Include covers the RevocationValues, so the
	// embedded CRL gets the archive timestamp's (earlier) generation time, not the current time.
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	tsa := newTestTSA(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{SigningTime: time.Unix(gSts, 0)}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	crlDER := revokingCRL(t, ca, caKey, time.Unix(crlThis, 0), time.Unix(revFuture, 0))
	extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{crlDER}})
	qp := findQualifyingProperties(etreeEl(sigEl))
	usp := xadesChild(xadesChild(qp, "UnsignedProperties"), "UnsignedSignatureProperties")
	xadesChild(usp, "RevocationValues").CreateAttr(attrID, "rv1")

	sig, err := ParseSignature(sigEl)
	if err != nil {
		t.Fatal(err)
	}
	ats := etree.NewElement("xadesv141:ArchiveTimeStamp")
	ats.CreateAttr("xmlns:xadesv141", NamespaceXAdES141)
	ats.CreateElement("ds:CanonicalizationMethod").CreateAttr(attrAlgorithm, string(AlgExcC14N))
	inc := etree.NewElement("xades:Include")
	inc.CreateAttr(attrURI, "#rv1")
	ats.InsertChildAt(0, inc)
	enc := ats.CreateElement("xades:EncapsulatedTimeStamp")
	usp.AddChild(ats)
	input, err := archiveTimeStampInput(etreeDoc(doc), sig, qp, usp, ats, AlgExcC14N, nil, defaultIDAttrs)
	if err != nil {
		t.Fatal(err)
	}
	tsa.now = time.Unix(gAts, 0)
	token, err := tsa.Timestamp(context.Background(), input, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	enc.SetText(base64.StdEncoding.EncodeToString(token))

	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Now: fixedNow(tNow)}
	ctx, ok := v.buildLTAContext(etreeDoc(doc), etreeEl(sigEl))
	if !ok {
		t.Fatal("buildLTAContext: not ok")
	}
	crl, err := x509.ParseRevocationList(crlDER)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := ctx.poe.poe(crl.Raw)
	if !ok || !got.Equal(time.Unix(gAts, 0)) {
		t.Errorf("included CRL POE = %v (set=%v), want the archive-timestamp time %v", got, ok, time.Unix(gAts, 0))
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
	qp := findQualifyingProperties(etreeEl(sigEl))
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
	if _, err := archiveTimeStampInput(etreeDoc(doc), sig, qp, usp, ats, AlgExcC14N, nil, defaultIDAttrs); err == nil {
		t.Error("an ArchiveTimeStamp Include referencing a missing element must error")
	}
}
