package xmldsig

import (
	"crypto"
	"crypto/x509"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/beevik/etree"
	"golang.org/x/crypto/ocsp"
)

// TestTlcovAlgorithmIDForHashUnmapped covers the no-match fallthrough of algorithmIDForHash
// (timestamp.go:57): a crypto.Hash that is not in digestHashes yields the empty AlgorithmID, which
// parseTimeStampToken then feeds to the policy Digest map — an unmapped (and so disallowed) digest.
func TestTlcovAlgorithmIDForHashUnmapped(t *testing.T) {
	// crypto.MD4 is never a XAdES digest URI, so it has no reverse mapping.
	if got := algorithmIDForHash(crypto.MD4); got != "" {
		t.Errorf("algorithmIDForHash(MD4) = %q, want \"\" (no reverse mapping)", got)
	}
	// A mapped hash still resolves (guards against a mutation that always returns "").
	if got := algorithmIDForHash(crypto.SHA256); got == "" {
		t.Error("algorithmIDForHash(SHA256) = \"\", want a non-empty digest URI")
	}
	// An unmapped digest is not policy-allowed: DefaultPolicy().Digest[""] must be false, so the
	// fallthrough deny is fail-closed.
	if DefaultPolicy().Digest[""] {
		t.Error("the empty digest AlgorithmID must not be policy-allowed (fail-closed)")
	}
}

// TestTlcovTimestampC14NDefaultsWhenAbsent covers timestampC14N's absent-CanonicalizationMethod
// branch (timestamp.go:134): with no ds:CanonicalizationMethod child it defaults to Canonical XML
// 1.0 (the XMLDSIG default), with no inclusive-namespace prefixes.
func TestTlcovTimestampC14NDefaultsWhenAbsent(t *testing.T) {
	// A XAdESTimeStamp element with no CanonicalizationMethod child.
	bare := etree.NewElement("xades:SignatureTimeStamp")
	bare.CreateAttr("xmlns:xades", NamespaceXAdES)
	c14n, prefixes, err := timestampC14N(bare, DefaultPolicy())
	if err != nil {
		t.Fatalf("absent CanonicalizationMethod: unexpected error %v", err)
	}
	if c14n != AlgC14N10 {
		t.Errorf("absent CanonicalizationMethod: c14n = %q, want %q (XMLDSIG default)", c14n, AlgC14N10)
	}
	if prefixes != nil {
		t.Errorf("absent CanonicalizationMethod: prefixes = %v, want nil", prefixes)
	}

	// With a CanonicalizationMethod present the algorithm is read from it (guards the mutation that
	// always returns the default).
	withCM := etree.NewElement("xades:SignatureTimeStamp")
	withCM.CreateAttr("xmlns:xades", NamespaceXAdES)
	cm := withCM.CreateElement("ds:CanonicalizationMethod")
	cm.CreateAttr("xmlns:ds", NamespaceDS)
	cm.CreateAttr(attrAlgorithm, string(AlgExcC14N))
	if got, _, err := timestampC14N(withCM, DefaultPolicy()); err != nil || got != AlgExcC14N {
		t.Errorf("present CanonicalizationMethod: c14n = %q, err = %v, want %q", got, err, AlgExcC14N)
	}
}

// TestTimestampC14NAllowList covers the INV-ALG-ALLOWLIST enforcement on the (unsigned) timestamp
// ds:CanonicalizationMethod: a recognized-but-not-allow-listed algorithm, and the C14N 1.0 default
// when the policy forbids it, both fail closed (ErrAlgorithmNotAllowed) rather than being honored.
func TestTimestampC14NAllowList(t *testing.T) {
	// A policy whose canonicalization allow-list permits ONLY exclusive c14n.
	restricted := DefaultPolicy()
	restricted.Canonicalization = map[AlgorithmID]bool{AlgExcC14N: true}

	// A timestamp declaring a recognized but now-forbidden c14n (C14N 1.1) must be rejected.
	forbidden := etree.NewElement("xades:SignatureTimeStamp")
	forbidden.CreateAttr("xmlns:xades", NamespaceXAdES)
	cm := forbidden.CreateElement("ds:CanonicalizationMethod")
	cm.CreateAttr("xmlns:ds", NamespaceDS)
	cm.CreateAttr(attrAlgorithm, string(AlgC14N11))
	if _, _, err := timestampC14N(forbidden, restricted); !errors.Is(err, ErrAlgorithmNotAllowed) {
		t.Errorf("forbidden c14n: got %v, want ErrAlgorithmNotAllowed", err)
	}

	// The absent-method C14N 1.0 default is also subject to the allow-list: forbidden here.
	bare := etree.NewElement("xades:SignatureTimeStamp")
	bare.CreateAttr("xmlns:xades", NamespaceXAdES)
	if _, _, err := timestampC14N(bare, restricted); !errors.Is(err, ErrAlgorithmNotAllowed) {
		t.Errorf("forbidden default c14n: got %v, want ErrAlgorithmNotAllowed", err)
	}

	// The allow-listed algorithm passes.
	allowed := etree.NewElement("xades:SignatureTimeStamp")
	allowed.CreateAttr("xmlns:xades", NamespaceXAdES)
	cm2 := allowed.CreateElement("ds:CanonicalizationMethod")
	cm2.CreateAttr("xmlns:ds", NamespaceDS)
	cm2.CreateAttr(attrAlgorithm, string(AlgExcC14N))
	if got, _, err := timestampC14N(allowed, restricted); err != nil || got != AlgExcC14N {
		t.Errorf("allowed c14n: got %q err %v, want %q", got, err, AlgExcC14N)
	}
}

// TestTlcovCheckTimeStampingEKUGuards covers the two uncovered rejection branches of
// checkTimeStampingEKU: the nil-signer guard (timestamp.go:238) and the missing-extKeyUsage-extension
// guard (timestamp.go:253). Both are fail-closed: a TSA token with no signer certificate, or whose
// signer claims the timeStamping EKU but carries no extKeyUsage EXTENSION (so its criticality cannot
// be enforced per RFC 3161 §2.3), must be rejected.
func TestTlcovCheckTimeStampingEKUGuards(t *testing.T) {
	// nil signer certificate (timestamp.go:238).
	if err := checkTimeStampingEKU(nil); err == nil {
		t.Error("checkTimeStampingEKU(nil) must error (no signer certificate)")
	}

	// A certificate whose parsed ExtKeyUsage is exactly id-kp-timeStamping (passing the 241 guard)
	// but with NO extKeyUsage extension in Extensions — so the criticality loop falls through to the
	// missing-extension error (timestamp.go:253). This state is unreachable from a DER parse (the
	// ExtKeyUsage slice is populated FROM the extension), so it is built as a struct literal.
	noEKUExt := &x509.Certificate{
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		// Extensions intentionally empty: the timeStamping EKU is "claimed" with no extension to
		// carry its mandated criticality bit.
	}
	if err := checkTimeStampingEKU(noEKUExt); err == nil {
		t.Error("a TSA cert with no extKeyUsage extension must be rejected (RFC 3161 §2.3)")
	}
}

// TestTlcovIncludedObjectDERSkips covers includedObjectDER's two skip branches (lta.go:303, 307):
// an Include whose URI is not a same-document #id reference, and an Include whose #id does not
// resolve to any element. Both must contribute NO object DER — a distributed ArchiveTimeStamp must
// never grant a POE for an object it does not actually cover.
func TestTlcovIncludedObjectDERSkips(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, _ := testLeaf(t, ca, caKey)

	// A document containing a real xades:CertificateValues (Id="cv") the Include can resolve to, and
	// a non-values element (Id="present").
	doc := etree.NewDocument()
	root := doc.CreateElement("w")
	root.CreateAttr("xmlns:xades", NamespaceXAdES)
	root.CreateAttr("xmlns:ds", NamespaceDS)
	cv := buildCertificateValues([]*x509.Certificate{ca, leaf})
	cv.CreateAttr(attrID, "cv")
	root.AddChild(cv)
	root.CreateElement("plain").CreateAttr(attrID, "present")

	mkATS := func(uris ...string) *etree.Element {
		ats := etree.NewElement("xades:ArchiveTimeStamp")
		ats.CreateAttr("xmlns:xades", NamespaceXAdES)
		for _, u := range uris {
			inc := ats.CreateElement("xades:Include")
			inc.CreateAttr(attrURI, u)
		}
		return ats
	}

	// Positive: a #id resolving to a real CertificateValues yields exactly the two cert DERs — this
	// makes an "always continue" mutation of either guard detectable (it would drop to zero).
	if got := includedObjectDER(doc, mkATS("#cv"), defaultIDAttrs); len(got) != 2 {
		t.Fatalf("Include to a CertificateValues must yield both cert DERs, got %d", len(got))
	}

	// Non-#id URI → objectReferenceTarget errors → skipped (lta.go:303).
	if got := includedObjectDER(doc, mkATS("http://example.com/not-a-fragment"), defaultIDAttrs); len(got) != 0 {
		t.Errorf("non-#id Include must contribute nothing, got %d DERs", len(got))
	}
	// Dangling #id (no such element) → resolveID returns (nil,nil) → skipped (lta.go:307).
	if got := includedObjectDER(doc, mkATS("#absent"), defaultIDAttrs); len(got) != 0 {
		t.Errorf("dangling Include must contribute nothing, got %d DERs", len(got))
	}
	// A #id resolving to a non-values element resolves but encapsulatedObjectDER yields nothing.
	if got := includedObjectDER(doc, mkATS("#present"), defaultIDAttrs); len(got) != 0 {
		t.Errorf("Include to a non-values element must contribute nothing, got %d DERs", len(got))
	}
}

// TestTlcovSelectRevocationForSlidingOCSPGuards covers the uncovered OCSP skip/accept branches of
// selectRevocationForSliding (lta.go:396, 399, 402, 405, 409) from a unique angle to the existing
// TestSelectRevocationForSliding* tests: every guard rejects revocation data that is unauthenticated,
// signed by an unauthorised delegated responder, for the wrong serial, or not yet proven to exist —
// and the Revoked-status branch reports the certificate revoked.
func TestTlcovSelectRevocationForSlidingOCSPGuards(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, _ := testLeaf(t, ca, caKey)
	other, otherKey := testCA(t)
	control := time.Unix(tNow, 0) // 2023-07, after revPast (the OCSP ThisUpdate)

	// Helper: a poeSet that proves a raw object existed at gAts (<= control).
	withPOE := func(raws ...[]byte) *poeSet {
		p := newPOESet()
		for _, r := range raws {
			p.add(r, time.Unix(gAts, 0))
		}
		return p
	}
	parse := func(der []byte, issuer *x509.Certificate) *ocsp.Response {
		r, err := ocsp.ParseResponse(der, issuer)
		if err != nil {
			t.Fatalf("ocsp.ParseResponse: %v", err)
		}
		return r
	}

	// (lta.go:396) ParseResponse against the WRONG issuer fails authentication → skipped. The raw
	// bytes are a real good response from `other`; re-parsing against `other` for the struct, but
	// selectRevocation is called with issuer=ca, so its internal ParseResponse(raw, ca) fails.
	wrongIssuerDER := signedOCSP(t, other, other, otherKey, leaf.SerialNumber, ocsp.Good)
	wrongIssuerResp := parse(wrongIssuerDER, other)
	if got := selectRevocationForSliding(leaf, ca, nil, []*ocsp.Response{wrongIssuerResp}, withPOE(wrongIssuerDER), control); len(got) != 0 {
		t.Errorf("OCSP unauthenticated against the issuer must be skipped, got %d", len(got))
	}

	// (lta.go:399) A DELEGATED responder WITHOUT the id-kp-OCSPSigning EKU must be skipped
	// (RFC 6960 §4.2.2.2) even though the response is otherwise authentic against the issuer.
	responder, responderKey := ocspResponder(t, ca, caKey, false) // withEKU=false
	delegatedDER := signedOCSP(t, ca, responder, responderKey, leaf.SerialNumber, ocsp.Good)
	delegatedResp := parse(delegatedDER, ca)
	if got := selectRevocationForSliding(leaf, ca, nil, []*ocsp.Response{delegatedResp}, withPOE(delegatedDER), control); len(got) != 0 {
		t.Errorf("delegated responder without OCSPSigning EKU must be skipped, got %d", len(got))
	}
	// A delegated responder WITH the EKU is accepted (guards a mutation that drops the EKU check or
	// always-skips delegated responders).
	okResponder, okResponderKey := ocspResponder(t, ca, caKey, true)
	okDelegatedDER := signedOCSP(t, ca, okResponder, okResponderKey, leaf.SerialNumber, ocsp.Good)
	okDelegatedResp := parse(okDelegatedDER, ca)
	if got := selectRevocationForSliding(leaf, ca, nil, []*ocsp.Response{okDelegatedResp}, withPOE(okDelegatedDER), control); len(got) != 1 || got[0].revoked {
		t.Errorf("delegated responder WITH OCSPSigning EKU must be accepted (not revoked), got %+v", got)
	}

	// (lta.go:402) A response for a DIFFERENT serial than the certificate must be skipped.
	otherSerialDER := signedOCSP(t, ca, ca, caKey, big.NewInt(0x9999), ocsp.Good)
	otherSerialResp := parse(otherSerialDER, ca)
	if got := selectRevocationForSliding(leaf, ca, nil, []*ocsp.Response{otherSerialResp}, withPOE(otherSerialDER), control); len(got) != 0 {
		t.Errorf("OCSP for a different serial must be skipped, got %d", len(got))
	}

	// (lta.go:405) A response whose ThisUpdate is NOT before control-time must be skipped (it cannot
	// inform the slide at this control-time). revPast is the ThisUpdate; a control AT revPast makes
	// ThisUpdate.Before(control) false.
	goodDER := signedOCSP(t, ca, ca, caKey, leaf.SerialNumber, ocsp.Good)
	goodResp := parse(goodDER, ca)
	atIssue := time.Unix(revPast, 0)
	if got := selectRevocationForSliding(leaf, ca, nil, []*ocsp.Response{goodResp}, withPOE(goodDER), atIssue); len(got) != 0 {
		t.Errorf("OCSP with ThisUpdate at/after control-time must be skipped, got %d", len(got))
	}
	// The same response IS selected when control is after ThisUpdate and a POE exists (guards the
	// ThisUpdate comparison mutation).
	if got := selectRevocationForSliding(leaf, ca, nil, []*ocsp.Response{goodResp}, withPOE(goodDER), control); len(got) != 1 || got[0].revoked {
		t.Errorf("a good OCSP with ThisUpdate<control and a POE must be selected (not revoked), got %+v", got)
	}
	// And it is NOT selected without a POE (the second half of the lta.go:405 guard).
	if got := selectRevocationForSliding(leaf, ca, nil, []*ocsp.Response{goodResp}, newPOESet(), control); len(got) != 0 {
		t.Errorf("OCSP without a proof of existence must be skipped, got %d", len(got))
	}

	// (lta.go:409) A REVOKED response (authentic, matching serial, ThisUpdate<control, with a POE)
	// yields one REVOKED instance carrying the revocation time/reason.
	revokedDER := signedOCSP(t, ca, ca, caKey, leaf.SerialNumber, ocsp.Revoked)
	revokedResp := parse(revokedDER, ca)
	got := selectRevocationForSliding(leaf, ca, nil, []*ocsp.Response{revokedResp}, withPOE(revokedDER), control)
	if len(got) != 1 || !got[0].revoked {
		t.Fatalf("a revoked OCSP must yield one revoked instance, got %+v", got)
	}
	if !got[0].revTime.Equal(time.Unix(revPast, 0)) {
		t.Errorf("revoked instance revTime = %v, want %v", got[0].revTime, time.Unix(revPast, 0))
	}
}

// TestTlcovBuildLTAContextGuards covers buildLTAContext's early fail-closed guards (lta.go:88-102):
// without TSA roots, without a parseable signature, without a signing leaf, and without the
// QualifyingProperties / UnsignedSignatureProperties scaffold, no LTA context is built (the §5.6
// process cannot establish any trusted POE, so it must return ok=false rather than proceed).
func TestTlcovBuildLTAContextGuards(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	tsa := newTestTSA(t)

	// A B-B signature: has QualifyingProperties but no UnsignedSignatureProperties.
	bbDoc := parseDoc(t, `<doc><content>x</content></doc>`)
	bbSig, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).
		SignEnveloped(bbDoc, bbDoc.Root())
	if err != nil {
		t.Fatal(err)
	}

	// A B-T signature: extended with a SignatureTimeStamp, so it HAS an UnsignedSignatureProperties.
	// Used to isolate the no-TSA-roots guard (lta.go:84) from the USP-absent guard (lta.go:100).
	btDoc := parseDoc(t, `<doc><content>x</content></doc>`)
	btSig, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).
		SignEnveloped(btDoc, btDoc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if err := ExtendT(btDoc, btSig, tsa, ExtendTOptions{}); err != nil {
		t.Fatal(err)
	}

	// Sanity: WITH TSA roots, the B-T signature yields a context (so the no-roots case below isolates
	// only the lta.go:84 guard, not some other failure).
	if _, ok := (&Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots}).buildLTAContext(etreeDoc(btDoc), etreeEl(btSig)); !ok {
		t.Fatal("buildLTAContext on a B-T signature WITH TSA roots must return ok=true")
	}

	// No TSA roots → no timestamp can be a trusted POE (lta.go:84). The B-T signature has a USP, so
	// only the lta.go:84 guard can produce ok=false here.
	if _, ok := (&Verifier{Roots: rootsOf(ca)}).buildLTAContext(etreeDoc(btDoc), etreeEl(btSig)); ok {
		t.Error("buildLTAContext without TSA roots must return ok=false")
	}

	// A signature element that does not parse (lta.go:88): an empty ds:Signature has no SignedInfo.
	empty := etree.NewElement("ds:Signature")
	empty.CreateAttr("xmlns:ds", NamespaceDS)
	if _, ok := (&Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots}).buildLTAContext(etreeDoc(bbDoc), empty); ok {
		t.Error("buildLTAContext on an unparseable signature must return ok=false")
	}

	// A valid B-B signature has no UnsignedSignatureProperties (lta.go:100): buildLTAContext reaches
	// the USP guard and returns ok=false.
	if _, ok := (&Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots}).buildLTAContext(etreeDoc(bbDoc), etreeEl(bbSig)); ok {
		t.Error("buildLTAContext on a B-B signature with no UnsignedSignatureProperties must return ok=false")
	}
}
