package xmldsig

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"testing"
	"time"
)

func TestRenewedDigestsV2(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	tsa := newTestTSA(t)
	doc := parseDoc(t, `<root><d1 Id="d1">payload-one</d1><d2 Id="d2">payload-two</d2></root>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).Sign(doc, &Request{
		Manifests: []ManifestSpec{{Id: "mani1", References: []RefSpec{{URI: "#d1"}, {URI: "#d2"}}}},
		Parent:    doc.Root(),
	})
	if err != nil {
		t.Fatal(err)
	}
	tsa.now = time.Unix(1700000000, 0)
	if err := Extend(doc, sigEl, LevelLTA, ExtendOptions{TSA: tsa, RenewManifestDigests: &RenewedDigestsSpec{DigestMethod: AlgSHA512}}); err != nil {
		t.Fatalf("extend LTA + renew: %v", err)
	}

	usp := xadesChild(xadesChild(findQualifyingProperties(sigEl), "UnsignedProperties"), "UnsignedSignatureProperties")
	rd := xadesChild(usp, "RenewedDigestsV2")
	if rd == nil || rd.NamespaceURI() != NamespaceXAdES141 {
		t.Fatalf("RenewedDigestsV2 not emitted in v1.4.1 namespace: %v", rd)
	}
	rdvs := xadesChildren(rd, "RecomputedDigestValue")
	if len(rdvs) != 2 {
		t.Fatalf("want 2 RecomputedDigestValue (one per manifest reference), got %d", len(rdvs))
	}

	// The first NewSDODigestValue is SHA-512 over d1's processed octets.
	manis, err := signedManifestElements(sigEl)
	if err != nil || len(manis) != 1 {
		t.Fatalf("signedManifestElements: %v (%d)", err, len(manis))
	}
	innerRef, err := parseReference(childElems(manis[0], NamespaceDS, elemReference)[0])
	if err != nil {
		t.Fatal(err)
	}
	data, err := referenceDigestInput(innerRef, doc, defaultIDAttrs)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := digest(AlgSHA512, data)
	got, err := base64.StdEncoding.DecodeString(xadesChild(rdvs[0], "NewSDODigestValue").Text())
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("NewSDODigestValue mismatch: got %x, want %x", got, want)
	}
	if xadesChild(rdvs[0], "OriginalRefDigest").Text() == "" {
		t.Error("OriginalRefDigest not computed")
	}

	// The archive timestamp covers the RenewedDigestsV2: tampering it breaks the archive imprint.
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Now: func() time.Time { return time.Unix(1700000000, 0) }}
	if _, err := v.VerifyXAdES(doc, sigEl); err != nil {
		t.Fatalf("verify before tamper: %v", err)
	}
	xadesChild(rdvs[0], "NewSDODigestValue").SetText("dGFtcGVyZWQ=")
	if _, err := v.VerifyXAdES(doc, sigEl); err == nil {
		t.Error("tampering the archive-covered RenewedDigestsV2 must break verification")
	}
}
