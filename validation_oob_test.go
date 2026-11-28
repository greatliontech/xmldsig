package xmldsig

import (
	"crypto/rsa"
	"crypto/x509"
	"testing"
	"time"
)

// signExpired signs a BES signature with an expired signing certificate, returning the document,
// signature element, and the issuing CA (so a test can build revocation data under the SAME CA).
func signExpired(t *testing.T) (*Document, *Element, *x509.Certificate, *x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	leaf, leafKey, ca, caKey := expiredLeaf(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	return doc, sigEl, leaf, ca, caKey
}

func TestValidateOutOfBoundsNotRevoked(t *testing.T) {
	// §5.2.6 step 7 / NOTE 8: the signing certificate has expired, but fresh revocation data from a
	// (still valid) issuer confirms it was not revoked → OUT_OF_BOUNDS_NOT_REVOKED, distinct from the
	// status-unknown OUT_OF_BOUNDS_NO_POE.
	doc, sigEl, _, ca, caKey := signExpired(t)
	crl := revokingCRL(t, ca, caKey, time.Unix(crlThis, 0), time.Unix(revFuture, 0)) // fresh at tNow, non-revoking
	extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{crl}})
	v := &Verifier{Roots: rootsOf(ca), Now: fixedNow(tNow)}
	if rep := v.Validate(doc, sigEl, ProcessBasic); rep.Indication != Indeterminate || rep.SubIndication != OutOfBoundsNotRevoked {
		t.Fatalf("got %s/%s, want INDETERMINATE/OUT_OF_BOUNDS_NOT_REVOKED (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

func TestValidateExpiredAndRevoked(t *testing.T) {
	// §5.2.6 step 4-b dominates step 7: an expired certificate that the (fresh) revocation data shows
	// revoked is REVOKED_NO_POE, not OUT_OF_BOUNDS_* — revocation outranks the expiry.
	doc, sigEl, leaf, ca, caKey := signExpired(t)
	crl := revokingCRL(t, ca, caKey, time.Unix(crlThis, 0), time.Unix(revFuture, 0), leaf.SerialNumber)
	extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{crl}})
	v := &Verifier{Roots: rootsOf(ca), Now: fixedNow(tNow)}
	if rep := v.Validate(doc, sigEl, ProcessBasic); rep.Indication != Indeterminate || rep.SubIndication != RevokedNoPOE {
		t.Fatalf("got %s/%s, want INDETERMINATE/REVOKED_NO_POE (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
	if rep := v.Validate(doc, sigEl, ProcessWithTime); rep.Indication != Indeterminate || rep.SubIndication != RevokedNoPOE {
		t.Fatalf("ProcessWithTime on expired+revoked leaf without POE: got %s/%s, want INDETERMINATE/REVOKED_NO_POE", rep.Indication, rep.SubIndication)
	}
}

func TestValidateLTVRecoversOutOfBoundsNotRevoked(t *testing.T) {
	// §5.5.4 step 4)d): a B-T signature whose signing certificate has expired but is confirmed not
	// revoked recovers to PASSED when best-signature-time (the trusted SignatureTimeStamp) falls within
	// the certificate's validity — without needing the §5.6 LTA process.
	doc, sigEl, _, ca, caKey := signExpired(t)
	tsa := newTestTSA(t)
	tsa.now = time.Unix(gSts, 0) // signature timestamp within the leaf's validity (2020)
	if err := ExtendT(doc, sigEl, tsa, ExtendTOptions{}); err != nil {
		t.Fatal(err)
	}
	crl := revokingCRL(t, ca, caKey, time.Unix(crlThis, 0), time.Unix(revFuture, 0)) // fresh at tNow
	extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{crl}})
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Now: fixedNow(tNow)}
	if rep := v.Validate(doc, sigEl, ProcessBasic); rep.SubIndication != OutOfBoundsNotRevoked {
		t.Fatalf("basic: got %s/%s, want OUT_OF_BOUNDS_NOT_REVOKED", rep.Indication, rep.SubIndication)
	}
	if rep := v.Validate(doc, sigEl, ProcessWithTime); rep.Indication != Passed {
		t.Fatalf("LTV: got %s/%s, want TOTAL-PASSED (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

func TestValidateLTVOutOfBoundsNotRevokedNoTimestampStays(t *testing.T) {
	// Step 4)d)c): without a signature timestamp, best-signature-time is current time — after the
	// expiry — so §5.5 cannot recover OUT_OF_BOUNDS_NOT_REVOKED (only §5.6, with an archive POE, can).
	doc, sigEl, _, ca, caKey := signExpired(t)
	crl := revokingCRL(t, ca, caKey, time.Unix(crlThis, 0), time.Unix(revFuture, 0))
	extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{crl}})
	v := &Verifier{Roots: rootsOf(ca), Now: fixedNow(tNow)}
	if rep := v.Validate(doc, sigEl, ProcessWithTime); rep.Indication != Indeterminate || rep.SubIndication != OutOfBoundsNotRevoked {
		t.Fatalf("LTV: got %s/%s, want INDETERMINATE/OUT_OF_BOUNDS_NOT_REVOKED (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

func TestValidateExpiredStaleRevocationStaysNoPOE(t *testing.T) {
	// With only stale-at-now revocation data the status is unknown, so the expiry stays
	// OUT_OF_BOUNDS_NO_POE (the refinement must not over-claim "not revoked" without fresh data).
	doc, sigEl, _, ca, caKey := signExpired(t)
	crl := revokingCRL(t, ca, caKey, time.Unix(crlThis, 0), time.Unix(crlNext, 0)) // nextUpdate 2020 ≪ tNow → stale
	extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{crl}})
	v := &Verifier{Roots: rootsOf(ca), Now: fixedNow(tNow)}
	if rep := v.Validate(doc, sigEl, ProcessBasic); rep.Indication != Indeterminate || rep.SubIndication != OutOfBoundsNoPOE {
		t.Fatalf("got %s/%s, want INDETERMINATE/OUT_OF_BOUNDS_NO_POE (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

func TestXAdESStructureCheckedOnRecovery(t *testing.T) {
	// The XAdES element invariants must hold for a recovery to reach PASSED. An expired-certificate
	// signature that would otherwise recover (OUT_OF_BOUNDS_NOT_REVOKED → §5.5 step 4)d), but whose
	// QualifyingProperties/@Target (not signed) has been tampered, must stay
	// INDETERMINATE/SIG_CONSTRAINTS_FAILURE — the chain-failure path runs the element checks too.
	leaf, leafKey, ca, caKey := expiredLeaf(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	tsa := newTestTSA(t)
	tsa.now = time.Unix(gSts, 0)
	if err := ExtendT(doc, sigEl, tsa, ExtendTOptions{}); err != nil {
		t.Fatal(err)
	}
	crl := revokingCRL(t, ca, caKey, time.Unix(crlThis, 0), time.Unix(revFuture, 0))
	extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{crl}})
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Now: fixedNow(tNow)}

	// Sanity: untampered, it recovers to PASSED.
	if rep := v.Validate(doc, sigEl, ProcessWithTime); rep.Indication != Passed {
		t.Fatalf("untampered: got %s/%s, want TOTAL-PASSED (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
	// Tamper the (unsigned) @Target.
	findQualifyingProperties(etreeEl(sigEl)).CreateAttr(attrTarget, "#wrong")
	if rep := v.Validate(doc, sigEl, ProcessWithTime); rep.Indication != Indeterminate || rep.SubIndication != SigConstraintsFailure {
		t.Fatalf("tampered @Target: got %s/%s, want INDETERMINATE/SIG_CONSTRAINTS_FAILURE (must not recover)", rep.Indication, rep.SubIndication)
	}
}
