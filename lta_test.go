package xmldsig

import (
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
	"time"

	"github.com/beevik/etree"
	"golang.org/x/crypto/ocsp"
)

// Times for the LTA scenarios: the signing certificate is valid [leafNB, leafNA] (2020-2022) and has
// expired by tNow (2023). The signature is timestamped (gSts) and archive-timestamped (gAts) while the
// certificate is still valid; the embedded CRL is issued (crlThis..crlNext) within validity too.
const (
	leafNB  = 1577836800 // 2020-01-01
	leafNA  = 1640995200 // 2022-01-01
	gSts    = 1580000000 // 2020-01-26 (signature timestamp)
	crlThis = 1585000000 // 2020-03-24 (CRL thisUpdate)
	crlNext = 1590000000 // 2020-05-20 (CRL nextUpdate)
	gAts    = 1600000000 // 2020-09-13 (archive timestamp)
)

// signBLTA builds a B-B signature with leaf, then optionally adds a SignatureTimeStamp (gSts != 0), an
// embedded CRL (crl != nil), and an ArchiveTimeStamp (gAts != 0), in that document order. The single
// TSA's clock is moved between the T and LTA extensions so both timestamps chain to the same root.
func signBLTA(t *testing.T, leaf *x509.Certificate, leafKey *rsa.PrivateKey, tsa *testTSA, gStsU int64, crl []byte, gAtsU int64) (*etree.Document, *etree.Element) {
	t.Helper()
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if gStsU != 0 {
		tsa.now = time.Unix(gStsU, 0)
		if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
			t.Fatalf("extend T: %v", err)
		}
	}
	if crl != nil {
		extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{crl}})
	}
	if gAtsU != 0 {
		tsa.now = time.Unix(gAtsU, 0)
		if err := Extend(doc, sigEl, LevelLTA, ExtendOptions{TSA: tsa}); err != nil {
			t.Fatalf("extend LTA: %v", err)
		}
	}
	return doc, sigEl
}

func expiredLeaf(t *testing.T) (*x509.Certificate, *rsa.PrivateKey, *x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	ca, caKey := testCA(t)
	leaf, leafKey := issuedCert(t, "LTA Leaf", 50, false, ca, caKey, time.Unix(leafNB, 0), time.Unix(leafNA, 0))
	return leaf, leafKey, ca, caKey
}

func TestLTARecoversExpiredCert(t *testing.T) {
	// The headline §5.6 recovery: the signing certificate has expired at validation time (§5.5 →
	// OUT_OF_BOUNDS_NO_POE), but the signature is proven (by the signature timestamp) to have existed
	// while the certificate was valid, and the embedded, CA-signed CRL proves it was not revoked. Past
	// signature validation (§5.6.2.4) slides control-time back into the validity window → TOTAL-PASSED.
	leaf, leafKey, ca, caKey := expiredLeaf(t)
	tsa := newTestTSA(t)
	crl := revokingCRL(t, ca, caKey, time.Unix(crlThis, 0), time.Unix(crlNext, 0)) // covers issuer, revokes nothing
	doc, sigEl := signBLTA(t, leaf, leafKey, tsa, gSts, crl, gAts)
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Now: fixedNow(tNow)}

	if rep := v.Validate(doc, sigEl, ProcessWithTime); rep.Indication != Indeterminate || rep.SubIndication != OutOfBoundsNoPOE {
		t.Fatalf("LTV: got %s/%s, want INDETERMINATE/OUT_OF_BOUNDS_NO_POE (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
	rep := v.Validate(doc, sigEl, ProcessArchival)
	if rep.Indication != Passed {
		t.Fatalf("LTA: got %s/%s, want TOTAL-PASSED (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
	if !rep.HasBestSignatureTime || !rep.BestSignatureTime.Equal(time.Unix(gSts, 0)) {
		t.Errorf("best-signature-time: got %v, want %v", rep.BestSignatureTime, time.Unix(gSts, 0))
	}
}

func TestLTAPOEExtraction(t *testing.T) {
	// White-box test of POE extraction (§5.6.2.3): the archive timestamp lowers the embedded CRL's POE
	// from current time to its generation time, and best-signature-time is the earliest timestamp.
	leaf, leafKey, ca, caKey := expiredLeaf(t)
	tsa := newTestTSA(t)
	crl := revokingCRL(t, ca, caKey, time.Unix(crlThis, 0), time.Unix(crlNext, 0))
	doc, sigEl := signBLTA(t, leaf, leafKey, tsa, gSts, crl, gAts)
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Now: fixedNow(tNow)}

	ctx, ok := v.buildLTAContext(doc, sigEl)
	if !ok {
		t.Fatal("buildLTAContext: not ok")
	}
	if !ctx.bestSig.Equal(time.Unix(gSts, 0)) {
		t.Errorf("best-signature-time: got %v, want %v (earliest timestamp)", ctx.bestSig, time.Unix(gSts, 0))
	}
	if len(ctx.crls) != 1 {
		t.Fatalf("got %d embedded CRLs, want 1", len(ctx.crls))
	}
	got, ok := ctx.poe.poe(ctx.crls[0].Raw)
	if !ok || !got.Equal(time.Unix(gAts, 0)) {
		t.Errorf("CRL POE: got %v (set=%v), want the archive-timestamp time %v", got, ok, time.Unix(gAts, 0))
	}
}

func TestLTANoRecoveryWithoutSignatureTimestamp(t *testing.T) {
	// Without a signature timestamp, the earliest proof of existence of the signature value is the
	// archive timestamp — created AFTER the revocation data, so best-signature-time is after the
	// validation time and the proof does not bear on the signing window. No recovery.
	leaf, leafKey, ca, caKey := expiredLeaf(t)
	tsa := newTestTSA(t)
	crl := revokingCRL(t, ca, caKey, time.Unix(crlThis, 0), time.Unix(crlNext, 0))
	doc, sigEl := signBLTA(t, leaf, leafKey, tsa, 0, crl, gAts) // gSts=0 ⇒ no signature timestamp
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Now: fixedNow(tNow)}
	if rep := v.Validate(doc, sigEl, ProcessArchival); rep.Indication != Indeterminate || rep.SubIndication != OutOfBoundsNoPOE {
		t.Fatalf("LTA: got %s/%s, want INDETERMINATE/OUT_OF_BOUNDS_NO_POE", rep.Indication, rep.SubIndication)
	}
}

func TestLTANoRecoveryWithoutTSARoots(t *testing.T) {
	leaf, leafKey, ca, caKey := expiredLeaf(t)
	tsa := newTestTSA(t)
	crl := revokingCRL(t, ca, caKey, time.Unix(crlThis, 0), time.Unix(crlNext, 0))
	doc, sigEl := signBLTA(t, leaf, leafKey, tsa, gSts, crl, gAts)
	v := &Verifier{Roots: rootsOf(ca), TSARoots: nil, Now: fixedNow(tNow)} // no TSA trust anchors
	if rep := v.Validate(doc, sigEl, ProcessArchival); rep.Indication != Indeterminate || rep.SubIndication != SigConstraintsFailure {
		t.Fatalf("LTA without TSA roots: got %s/%s, want INDETERMINATE/SIG_CONSTRAINTS_FAILURE", rep.Indication, rep.SubIndication)
	}
}

func TestLTARevokedBeforeSigningNotRecovered(t *testing.T) {
	// The certificate was revoked BEFORE the signature was timestamped: validation-time sliding lands at
	// the revocation time, which is before best-signature-time, so the signature-value POE does not
	// precede the validation time → no recovery (the signature was made with a revoked certificate).
	leaf, leafKey, ca, caKey := expiredLeaf(t)
	tsa := newTestTSA(t)
	// CRL revokes the leaf at its thisUpdate (revBefore), which is before the signature timestamp.
	const revBefore = gSts - 5000000 // ~2 months before gSts, still within validity
	crl := revokingCRL(t, ca, caKey, time.Unix(revBefore, 0), time.Unix(crlNext, 0), leaf.SerialNumber)
	doc, sigEl := signBLTA(t, leaf, leafKey, tsa, gSts, crl, gAts)
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Now: fixedNow(tNow)}
	if rep := v.Validate(doc, sigEl, ProcessArchival); rep.Indication == Passed {
		t.Fatalf("a certificate revoked before signing must not recover; got %s/%s", rep.Indication, rep.SubIndication)
	}
}

func TestLTANotYetValid(t *testing.T) {
	// best-signature-time is before the signing certificate's notBefore: the signature provably
	// predates its own certificate → FAILED/NOT_YET_VALID (§5.6.2.4 step 3a).
	leaf, leafKey, ca, caKey := expiredLeaf(t)
	tsa := newTestTSA(t)
	crl := revokingCRL(t, ca, caKey, time.Unix(crlThis, 0), time.Unix(crlNext, 0))
	// Signature timestamp BEFORE the certificate's notBefore.
	const beforeNB = leafNB - 1000000
	doc, sigEl := signBLTA(t, leaf, leafKey, tsa, beforeNB, crl, gAts)
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Now: fixedNow(tNow)}
	if rep := v.Validate(doc, sigEl, ProcessArchival); rep.Indication != Failed || rep.SubIndication != NotYetValid {
		t.Fatalf("LTA: got %s/%s, want TOTAL-FAILED/NOT_YET_VALID (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

// signBLTA3 builds a 3-certificate-chain (root → intermediate → leaf, both leaf and intermediate
// expired by tNow) B-T + B-LT signature, embedding the intermediate and fresh non-revoking CRLs for
// both. With archive=true it also adds an ArchiveTimeStamp (which covers the embedded intermediate).
func signBLTA3(t *testing.T, archive bool, gStsU int64) (*etree.Document, *etree.Element, *x509.CertPool, *x509.CertPool) {
	t.Helper()
	root, rootKey := testCA(t)
	inter, interKey := issuedCert(t, "LTA Inter", 70, true, root, rootKey, time.Unix(leafNB, 0), time.Unix(leafNA, 0))
	leaf, leafKey := issuedCert(t, "LTA Leaf3", 71, false, inter, interKey, time.Unix(leafNB, 0), time.Unix(leafNA, 0))
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	tsa := newTestTSA(t)
	tsa.now = time.Unix(gStsU, 0)
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	// Fresh (nextUpdate = revFuture) non-revoking CRLs: root covers the intermediate, intermediate
	// covers the leaf — so validation-time sliding does not slide (control stays at current time).
	crlInter := revokingCRL(t, root, rootKey, time.Unix(crlThis, 0), time.Unix(revFuture, 0))
	crlLeaf := revokingCRL(t, inter, interKey, time.Unix(crlThis, 0), time.Unix(revFuture, 0))
	extendLTWith(t, doc, sigEl, &ValidationData{Certificates: []*x509.Certificate{inter}, CRLs: [][]byte{crlInter, crlLeaf}})
	if archive {
		tsa.now = time.Unix(gAts, 0)
		if err := Extend(doc, sigEl, LevelLTA, ExtendOptions{TSA: tsa}); err != nil {
			t.Fatal(err)
		}
	}
	return doc, sigEl, rootsOf(root), tsa.roots
}

func TestLTARecoversThroughExpiredIntermediate(t *testing.T) {
	// A 3-certificate chain whose intermediate has also expired: the archive timestamp gives the
	// intermediate (the leaf's issuer) a POE within its validity, satisfying §5.6.2.4 step 1, so the
	// signature recovers to TOTAL-PASSED. The archive value-POE for the intermediate is load-bearing —
	// without it the intermediate's only POE is at current time, outside its validity.
	doc, sigEl, roots, tsaRoots := signBLTA3(t, true, gSts)
	v := &Verifier{Roots: roots, TSARoots: tsaRoots, Now: fixedNow(tNow)}
	// The leaf's revocation data is signed by the (also expired) intermediate, so at the verifier's
	// current time the revocation data's issuer is out of validity — §5.2.6 step 8 → the §5.5 process
	// reports REVOCATION_OUT_OF_BOUNDS_NO_POE (which §5.5 cannot recover; only §5.6, via the archive POE).
	if rep := v.Validate(doc, sigEl, ProcessWithTime); rep.Indication != Indeterminate || rep.SubIndication != RevocationOutOfBoundsNoPOE {
		t.Fatalf("LTV: got %s/%s, want INDETERMINATE/REVOCATION_OUT_OF_BOUNDS_NO_POE", rep.Indication, rep.SubIndication)
	}
	if rep := v.Validate(doc, sigEl, ProcessArchival); rep.Indication != Passed {
		t.Fatalf("LTA: got %s/%s, want TOTAL-PASSED (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

func TestLTARevocationOutOfBoundsNoPOE(t *testing.T) {
	// The same 3-certificate chain WITHOUT the archive timestamp: the expired intermediate's only proof
	// of existence is at current time, outside its validity, so §5.6.2.4 step 1 cannot place the
	// issuer within its validity → INDETERMINATE/REVOCATION_OUT_OF_BOUNDS_NO_POE (not a recovery).
	doc, sigEl, roots, tsaRoots := signBLTA3(t, false, gSts)
	v := &Verifier{Roots: roots, TSARoots: tsaRoots, Now: fixedNow(tNow)}
	if rep := v.Validate(doc, sigEl, ProcessArchival); rep.Indication != Indeterminate || rep.SubIndication != RevocationOutOfBoundsNoPOE {
		t.Fatalf("LTA: got %s/%s, want INDETERMINATE/REVOCATION_OUT_OF_BOUNDS_NO_POE (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

func TestLTARevocationOutOfBoundsAfterExpiryIsNotRevoked(t *testing.T) {
	// §5.6.2.4 step 3c: the leaf and its (revocation-data) issuer have both expired
	// (REVOCATION_OUT_OF_BOUNDS_NO_POE), and the only proof of existence of the signature value — the
	// archive timestamp — is AFTER the leaf's expiry. The REVOCATION_OUT_OF_BOUNDS branch then
	// downgrades to OUT_OF_BOUNDS_NOT_REVOKED ("known not revoked, but out of bounds"), distinct from
	// the unchanged-status OUT_OF_BOUNDS branch. No signature timestamp, so best-signature-time is the
	// archive-timestamp time.
	root, rootKey := testCA(t)
	inter, interKey := issuedCert(t, "Inter OOB", 70, true, root, rootKey, time.Unix(leafNB, 0), time.Unix(leafNA, 0))
	leaf, leafKey := issuedCert(t, "Leaf OOB", 71, false, inter, interKey, time.Unix(leafNB, 0), time.Unix(leafNA, 0))
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	crlInter := revokingCRL(t, root, rootKey, time.Unix(crlThis, 0), time.Unix(revFuture, 0))
	crlLeaf := revokingCRL(t, inter, interKey, time.Unix(crlThis, 0), time.Unix(revFuture, 0))
	extendLTWith(t, doc, sigEl, &ValidationData{Certificates: []*x509.Certificate{inter}, CRLs: [][]byte{crlInter, crlLeaf}})
	tsa := newTestTSA(t)
	const gAtsLate = leafNA + 8000000 // ~2022-04: after the leaf expired (2022-01), before tNow (2023-07)
	tsa.now = time.Unix(gAtsLate, 0)
	if err := Extend(doc, sigEl, LevelLTA, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	v := &Verifier{Roots: rootsOf(root), TSARoots: tsa.roots, Now: fixedNow(tNow)}
	if rep := v.Validate(doc, sigEl, ProcessArchival); rep.Indication != Indeterminate || rep.SubIndication != OutOfBoundsNotRevoked {
		t.Fatalf("got %s/%s, want INDETERMINATE/OUT_OF_BOUNDS_NOT_REVOKED (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

func TestLTANotYetValidDominatesRevocationOutOfBounds(t *testing.T) {
	// §5.6.2.4 step order: when best-signature-time is before the leaf's notBefore AND the issuer is
	// unreliable (held sig_cert_revocation_poe-status = REVOCATION_OUT_OF_BOUNDS_NO_POE), step 3a's
	// FAILED/NOT_YET_VALID must pre-empt the step-7 return of the held status. Uses the 3-cert chain
	// (expired intermediate ⇒ unreliable issuer) with a signature timestamp before the leaf's notBefore.
	doc, sigEl, roots, tsaRoots := signBLTA3(t, false, leafNB-1000000)
	v := &Verifier{Roots: roots, TSARoots: tsaRoots, Now: fixedNow(tNow)}
	if rep := v.Validate(doc, sigEl, ProcessArchival); rep.Indication != Failed || rep.SubIndication != NotYetValid {
		t.Fatalf("LTA: got %s/%s, want TOTAL-FAILED/NOT_YET_VALID (NOT_YET_VALID must pre-empt the held status)", rep.Indication, rep.SubIndication)
	}
}

func TestValidateNotYetValidSignatureTimestamp(t *testing.T) {
	// A validated SignatureTimeStamp proves the signature existed BEFORE the (currently valid) signing
	// certificate's notBefore: the signature provably predates its own certificate → FAILED/NOT_YET_VALID
	// (EN 319 132-1 Annex G.2.2 / EN 319 102-1 §5.5.4 step 4a), not the conservative
	// SIG_CONSTRAINTS_FAILURE. The certificate is valid at current time, so this is the §5.5 NOT_YET_VALID
	// path distinct from the §5.6 expired-certificate one (TestLTANotYetValid).
	ca, caKey := testCA(t)
	const nb = gSts + 1000000 // notBefore AFTER the timestamp; cert still valid at tNow (notAfter far future)
	leaf, leafKey := issuedCert(t, "Backdated Leaf", 60, false, ca, caKey, time.Unix(nb, 0), time.Unix(1<<31, 0))
	tsa := newTestTSA(t)
	doc, sigEl := signBLTA(t, leaf, leafKey, tsa, gSts, nil, 0) // SignatureTimeStamp at gSts, no archive
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Now: fixedNow(tNow)}
	if rep := v.Validate(doc, sigEl, ProcessBasic); rep.Indication != Failed || rep.SubIndication != NotYetValid {
		t.Fatalf("got %s/%s, want TOTAL-FAILED/NOT_YET_VALID (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
	// Without configured TSA roots the timestamp is not trusted (its time is attacker-controllable), so
	// the definitive FAILED/NOT_YET_VALID must NOT be drawn — it stays the conservative INDETERMINATE.
	vNoTSA := &Verifier{Roots: rootsOf(ca), Now: fixedNow(tNow)}
	if rep := vNoTSA.Validate(doc, sigEl, ProcessBasic); rep.Indication != Indeterminate || rep.SubIndication != SigConstraintsFailure {
		t.Fatalf("no TSA roots: got %s/%s, want INDETERMINATE/SIG_CONSTRAINTS_FAILURE (untrusted timestamp)", rep.Indication, rep.SubIndication)
	}
}

func TestPastSignatureValidationRevokedCA(t *testing.T) {
	// §5.6.2.4 step-3 REVOKED_CA branch (white-box). Chain leaf ← inter ← root, the intermediate CA
	// revoked at caRev by a root-signed CRL. The signature value and the leaf's (inter-signed) good-status
	// CRL both have a POE at gAts, BEFORE caRev — so the leaf status was asserted before the CA was
	// revoked. Validation-time sliding slides control to caRev and selects the leaf CRL only because its
	// POE is ≤ caRev, enforcing the step-3a guarantee; best-signature-time within the leaf's validity →
	// recover.
	const caRev = 1620000000 // between gAts (2020-09) and leafNA (2022-01)
	root, rootKey := testCA(t)
	inter, interKey := issuedCert(t, "RevCA Inter", 20, true, root, rootKey, time.Time{}, time.Time{})
	leaf, _ := issuedCert(t, "RevCA Leaf", 21, false, inter, interKey, time.Unix(leafNB, 0), time.Unix(leafNA, 0))
	caCRL, err := x509.ParseRevocationList(revokingCRL(t, root, rootKey, time.Unix(caRev, 0), time.Unix(revFuture, 0), inter.SerialNumber))
	if err != nil {
		t.Fatal(err)
	}
	leafCRL, err := x509.ParseRevocationList(revokingCRL(t, inter, interKey, time.Unix(leafNB+1000, 0), time.Unix(revFuture, 0)))
	if err != nil {
		t.Fatal(err)
	}
	v := &Verifier{Roots: rootsOf(root), Now: fixedNow(tNow)}
	build := func(leafCRLPOE int64) *ltaContext {
		poe := newPOESet()
		poe.addSig(time.Unix(gAts, 0))
		poe.add(caCRL.Raw, time.Unix(gAts, 0))
		poe.add(leafCRL.Raw, time.Unix(leafCRLPOE, 0))
		poe.add(inter.Raw, time.Unix(gAts, 0)) // §5.6.2.4 step 1: issuer within its validity
		return &ltaContext{poe: poe, leaf: leaf, union: []*x509.Certificate{leaf, inter}, crls: []*x509.RevocationList{caCRL, leafCRL}, bestSig: time.Unix(gAts, 0)}
	}
	// Leaf CRL POE before the CA revocation ⇒ recover to PASSED.
	if ind, sub := v.pastSignatureValidation(RevokedCANoPOE, build(gAts)); ind != Passed || sub != NoSubIndication {
		t.Errorf("leaf status asserted before CA revocation: got %s/%s, want TOTAL-PASSED", ind, sub)
	}
	// Leaf CRL POE AFTER the CA revocation ⇒ sliding cannot select it at the slid control-time, so the
	// leaf status is NOT proven to predate the CA revocation: no recovery.
	if ind, sub := v.pastSignatureValidation(RevokedCANoPOE, build(tNow)); ind == Passed {
		t.Errorf("leaf status asserted only AFTER CA revocation must not recover; got %s/%s", ind, sub)
	}
}

func TestPastSignatureValidationRevokedCAChainModel(t *testing.T) {
	// §5.6.2.4 REVOKED_CA under the CHAIN model. The leaf's good-status CRL has its only POE at tNow,
	// AFTER the CA's revocation time — so the shell-model step-3a guard would reject it. Under the chain
	// model the outcome depends on the CA's revocation REASON: an administrative reason does not slide
	// control-time (the CA key is uncompromised by premise) and recovery is tolerated; a key-compromise /
	// unknown reason slides control to caRev and the late leaf POE is then rejected (no recovery).
	const caRev = 1620000000
	root, rootKey := testCA(t)
	inter, interKey := issuedCert(t, "ChainRevCA Inter", 40, true, root, rootKey, time.Time{}, time.Time{})
	leaf, _ := issuedCert(t, "ChainRevCA Leaf", 41, false, inter, interKey, time.Unix(leafNB, 0), time.Unix(leafNA, 0))
	leafCRL, err := x509.ParseRevocationList(revokingCRL(t, inter, interKey, time.Unix(leafNB+1000, 0), time.Unix(revFuture, 0)))
	if err != nil {
		t.Fatal(err)
	}
	pol := DefaultPolicy()
	pol.ValidationModel = ChainModel
	v := &Verifier{Policy: pol, Roots: rootsOf(root), Now: fixedNow(tNow)}
	run := func(caReason int) (Indication, SubIndication) {
		caCRL, err := x509.ParseRevocationList(revokingCRLWithReason(t, root, rootKey, time.Unix(caRev, 0), time.Unix(revFuture, 0), caReason, inter.SerialNumber))
		if err != nil {
			t.Fatal(err)
		}
		poe := newPOESet()
		poe.addSig(time.Unix(gAts, 0))
		poe.add(caCRL.Raw, time.Unix(gAts, 0))
		poe.add(leafCRL.Raw, time.Unix(tNow, 0)) // leaf good-status POE AFTER caRev
		poe.add(inter.Raw, time.Unix(gAts, 0))
		ctx := &ltaContext{poe: poe, leaf: leaf, union: []*x509.Certificate{leaf, inter}, crls: []*x509.RevocationList{caCRL, leafCRL}, bestSig: time.Unix(gAts, 0)}
		return v.pastSignatureValidation(RevokedCANoPOE, ctx)
	}
	// Administrative CA revocation (superseded): chain model tolerates the late leaf POE → recover.
	if ind, sub := run(ocsp.Superseded); ind != Passed || sub != NoSubIndication {
		t.Errorf("chain model / superseded CA: got %s/%s, want TOTAL-PASSED (tolerated)", ind, sub)
	}
	// Key-compromise CA revocation: control slides to caRev, the late leaf POE is rejected → no recover.
	if ind, sub := run(ocsp.KeyCompromise); ind == Passed {
		t.Errorf("chain model / keyCompromise CA with a post-revocation leaf POE must not recover; got %s/%s", ind, sub)
	}
}

func TestPastSignatureValidationSuspended(t *testing.T) {
	// §5.6.2.4 step-3 suspended-TRY_LATER branch (white-box). The leaf is suspended (certificateHold) at
	// holdTime; the signature value's POE (gAts) predates the hold, so the signature is proven to predate
	// the suspension → recover. A non-suspended (good) leaf passed as TRY_LATER must NOT recover (it is the
	// distinct step-5 freshness case).
	const holdTime = 1620000000 // between gAts and leafNA
	ca, caKey := testCA(t)
	leaf, _ := issuedCert(t, "Suspended Leaf", 30, false, ca, caKey, time.Unix(leafNB, 0), time.Unix(leafNA, 0))
	v := &Verifier{Roots: rootsOf(ca), Now: fixedNow(tNow)}
	ctxFor := func(crlDER []byte) *ltaContext {
		crl, err := x509.ParseRevocationList(crlDER)
		if err != nil {
			t.Fatal(err)
		}
		poe := newPOESet()
		poe.addSig(time.Unix(gAts, 0))
		poe.add(crl.Raw, time.Unix(gAts, 0))
		return &ltaContext{poe: poe, leaf: leaf, union: []*x509.Certificate{leaf}, crls: []*x509.RevocationList{crl}, bestSig: time.Unix(gAts, 0)}
	}
	// Suspended leaf, signature predates the hold ⇒ recover.
	held := ctxFor(revokingCRLWithReason(t, ca, caKey, time.Unix(holdTime, 0), time.Unix(revFuture, 0), crlReasonCertificateHold, leaf.SerialNumber))
	if ind, sub := v.pastSignatureValidation(TryLater, held); ind != Passed || sub != NoSubIndication {
		t.Errorf("suspended leaf, signature predates hold: got %s/%s, want TOTAL-PASSED", ind, sub)
	}
	// A good (not suspended) leaf passed as TRY_LATER is the non-fresh step-5 case ⇒ no recovery here.
	good := ctxFor(revokingCRL(t, ca, caKey, time.Unix(leafNB+1000, 0), time.Unix(revFuture, 0)))
	if ind, sub := v.pastSignatureValidation(TryLater, good); ind != Indeterminate || sub != TryLater {
		t.Errorf("non-suspended TRY_LATER must not recover here; got %s/%s, want INDETERMINATE/TRY_LATER", ind, sub)
	}
}

func TestPastSignatureValidationStaleFreshAtBestSig(t *testing.T) {
	// §5.6.2.4 step 5: a TRY_LATER from good-but-non-fresh revocation data (stale at current time)
	// recovers when the data was FRESH relative to best-signature-time (the earliest proven-existence
	// time). The leaf is not revoked; its CRL is good but stale now, yet fresh at the signature's
	// proven-existence time (gSts).
	ca, caKey := testCA(t)
	leaf, _ := issuedCert(t, "Stale Leaf", 35, false, ca, caKey, time.Unix(leafNB, 0), time.Unix(1<<31, 0))
	staleCRL, err := x509.ParseRevocationList(revokingCRL(t, ca, caKey, time.Unix(crlThis, 0), time.Unix(crlNext, 0))) // good, stale at tNow
	if err != nil {
		t.Fatal(err)
	}
	poe := newPOESet()
	poe.addSig(time.Unix(gSts, 0))
	poe.add(staleCRL.Raw, time.Unix(gSts, 0))
	ctx := &ltaContext{poe: poe, leaf: leaf, union: []*x509.Certificate{leaf}, crls: []*x509.RevocationList{staleCRL}, bestSig: time.Unix(gSts, 0)}
	v := &Verifier{Roots: rootsOf(ca), Now: fixedNow(tNow)}
	if ind, sub := v.pastSignatureValidation(TryLater, ctx); ind != Passed || sub != NoSubIndication {
		t.Errorf("stale-but-fresh-at-best-sig: got %s/%s, want TOTAL-PASSED", ind, sub)
	}
}

func TestPastSignatureValidationRevokedCAOutOfBounds(t *testing.T) {
	// §5.6.2.4 REVOKED_CA branch with best-signature-time OUTSIDE the leaf's validity → recovery is denied
	// with OUT_OF_BOUNDS_NOT_REVOKED (this branch has no NOT_YET_VALID sub-case). The CA is revoked AFTER
	// the leaf expired, so best-signature-time (after notAfter) still satisfies the sliding guard.
	const caRev = leafNA + 20000  // CA revoked just after the leaf expired
	const bestSig = leafNA + 5000 // after the leaf expired, but <= caRev so the slide guard passes
	root, rootKey := testCA(t)
	inter, interKey := issuedCert(t, "RevCA OOB Inter", 70, true, root, rootKey, time.Unix(leafNB-1000000, 0), time.Unix(caRev+1000000, 0))
	leaf, _ := issuedCert(t, "RevCA OOB Leaf", 71, false, inter, interKey, time.Unix(leafNB, 0), time.Unix(leafNA, 0))
	caCRL, err := x509.ParseRevocationList(revokingCRL(t, root, rootKey, time.Unix(caRev, 0), time.Unix(revFuture, 0), inter.SerialNumber))
	if err != nil {
		t.Fatal(err)
	}
	leafCRL, err := x509.ParseRevocationList(revokingCRL(t, inter, interKey, time.Unix(leafNB+1000, 0), time.Unix(revFuture, 0)))
	if err != nil {
		t.Fatal(err)
	}
	poe := newPOESet()
	poe.addSig(time.Unix(bestSig, 0))
	poe.add(caCRL.Raw, time.Unix(bestSig, 0))
	poe.add(leafCRL.Raw, time.Unix(bestSig, 0))
	poe.add(inter.Raw, time.Unix(bestSig, 0))
	ctx := &ltaContext{poe: poe, leaf: leaf, union: []*x509.Certificate{leaf, inter}, crls: []*x509.RevocationList{caCRL, leafCRL}, bestSig: time.Unix(bestSig, 0)}
	v := &Verifier{Roots: rootsOf(root), Now: fixedNow(tNow)}
	if ind, sub := v.pastSignatureValidation(RevokedCANoPOE, ctx); ind != Indeterminate || sub != OutOfBoundsNotRevoked {
		t.Errorf("REVOKED_CA, best-sig after notAfter: got %s/%s, want INDETERMINATE/OUT_OF_BOUNDS_NOT_REVOKED", ind, sub)
	}
}

func TestPastSignatureValidationSuspendedOutOfValidity(t *testing.T) {
	// §5.6.2.4 step-3 suspended branch, best-signature-time OUTSIDE the leaf's validity window (white-box):
	//   - before notBefore → NOT_YET_VALID (FAILED), the signature provably predates its own certificate;
	//   - after notAfter   → OUT_OF_BOUNDS_NOT_REVOKED (the cert is known not compromised, just expired).
	ca, caKey := testCA(t)
	leaf, _ := issuedCert(t, "Suspended OOV Leaf", 60, false, ca, caKey, time.Unix(leafNB, 0), time.Unix(leafNA, 0))
	v := &Verifier{Roots: rootsOf(ca), Now: fixedNow(tNow)}
	ctxFor := func(bestSig, holdTime int64) *ltaContext {
		crl, err := x509.ParseRevocationList(revokingCRLWithReason(t, ca, caKey, time.Unix(holdTime, 0), time.Unix(revFuture, 0), crlReasonCertificateHold, leaf.SerialNumber))
		if err != nil {
			t.Fatal(err)
		}
		poe := newPOESet()
		poe.addSig(time.Unix(bestSig, 0))
		poe.add(crl.Raw, time.Unix(bestSig, 0))
		return &ltaContext{poe: poe, leaf: leaf, union: []*x509.Certificate{leaf}, crls: []*x509.RevocationList{crl}, bestSig: time.Unix(bestSig, 0)}
	}
	// best-signature-time before the certificate's notBefore → NOT_YET_VALID.
	if ind, sub := v.pastSignatureValidation(TryLater, ctxFor(leafNB-100000, 1620000000)); ind != Failed || sub != NotYetValid {
		t.Errorf("suspended, best-sig before notBefore: got %s/%s, want TOTAL-FAILED/NOT_YET_VALID", ind, sub)
	}
	// best-signature-time after the certificate's notAfter → OUT_OF_BOUNDS_NOT_REVOKED.
	if ind, sub := v.pastSignatureValidation(TryLater, ctxFor(leafNA+5000, leafNA+10000)); ind != Indeterminate || sub != OutOfBoundsNotRevoked {
		t.Errorf("suspended, best-sig after notAfter: got %s/%s, want INDETERMINATE/OUT_OF_BOUNDS_NOT_REVOKED", ind, sub)
	}
}

func TestLTARecoverableIncludesRevokedCAAndTryLater(t *testing.T) {
	// The §5.6 routing gate must admit the REVOKED_CA / suspended-TRY_LATER sub-indications so they reach
	// past signature validation.
	for _, sub := range []SubIndication{RevokedCANoPOE, TryLater, RevokedNoPOE, OutOfBoundsNoPOE} {
		if !ltaRecoverable(sub) {
			t.Errorf("ltaRecoverable(%s) = false, want true", sub)
		}
	}
	for _, sub := range []SubIndication{HashFailure, SigCryptoFailure, NoCertificateChainFound} {
		if ltaRecoverable(sub) {
			t.Errorf("ltaRecoverable(%s) = true, want false", sub)
		}
	}
}

func TestLTARecoversExpiredCertOCSP(t *testing.T) {
	// The headline recovery driven by an OCSP "good" response rather than a CRL (exercises the OCSP
	// branch of validation-time sliding's data selection).
	leaf, leafKey, ca, caKey := expiredLeaf(t)
	tsa := newTestTSA(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	tsa.now = time.Unix(gSts, 0)
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	good := signedOCSP(t, ca, ca, caKey, leaf.SerialNumber, ocsp.Good) // thisUpdate within validity, fresh
	extendLTWith(t, doc, sigEl, &ValidationData{OCSPResponses: [][]byte{good}})
	tsa.now = time.Unix(gAts, 0)
	if err := Extend(doc, sigEl, LevelLTA, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Now: fixedNow(tNow)}
	if rep := v.Validate(doc, sigEl, ProcessArchival); rep.Indication != Passed {
		t.Fatalf("LTA via OCSP: got %s/%s, want TOTAL-PASSED (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

func TestSlideControlTime(t *testing.T) {
	// White-box test of the §5.6.2.2 slide branches over a leaf/anchor chain (anchor not checked).
	ca, caKey := testCA(t)
	leaf, _ := issuedCert(t, "Slide Leaf", 80, false, ca, caKey, time.Unix(leafNB, 0), time.Unix(leafNA, 0))
	chain := []*x509.Certificate{leaf, ca}
	v := &Verifier{Now: fixedNow(tNow)}

	// Step 2c: a not-revoked but stale CRL (nextUpdate before now) slides control-time to its thisUpdate.
	stale, err := x509.ParseRevocationList(revokingCRL(t, ca, caKey, time.Unix(crlThis, 0), time.Unix(crlNext, 0)))
	if err != nil {
		t.Fatal(err)
	}
	poe := newPOESet()
	poe.add(stale.Raw, time.Unix(gAts, 0))
	if got, ok := v.slideControlTime(chain, poe, []*x509.RevocationList{stale}, nil, nil); !ok || !got.Equal(time.Unix(crlThis, 0)) {
		t.Errorf("stale CRL: control slid to %v (ok=%v), want thisUpdate %v", got, ok, time.Unix(crlThis, 0))
	}

	// Step 2b: a revoking CRL slides control-time to the revocation time.
	const revAt = 1583000000 // 2020-02-29, distinct from crlThis
	rev, err := x509.ParseRevocationList(revokingCRL(t, ca, caKey, time.Unix(revAt, 0), time.Unix(revFuture, 0), leaf.SerialNumber))
	if err != nil {
		t.Fatal(err)
	}
	poe2 := newPOESet()
	poe2.add(rev.Raw, time.Unix(gAts, 0))
	if got, ok := v.slideControlTime(chain, poe2, []*x509.RevocationList{rev}, nil, nil); !ok || !got.Equal(time.Unix(revAt, 0)) {
		t.Errorf("revoking CRL: control slid to %v (ok=%v), want revocation time %v", got, ok, time.Unix(revAt, 0))
	}
}

func TestSlideForCryptoConstraints(t *testing.T) {
	// Direct test of the §5.6.2.2 step-2d slide function: monotone-backward, slides on the suite URI and
	// the standalone digest URI, never forward.
	const control = 1690000000 // tNow
	pol := func(m map[AlgorithmID]time.Time) Policy { p := DefaultPolicy(); p.AlgorithmExpiry = m; return p }
	cases := []struct {
		name   string
		alg    x509.SignatureAlgorithm
		expiry map[AlgorithmID]time.Time
		want   int64
	}{
		{"no sunset", x509.SHA256WithRSA, nil, control},
		{"future sunset never slides forward", x509.SHA256WithRSA, map[AlgorithmID]time.Time{AlgRSASHA256: time.Unix(control+1000, 0)}, control},
		{"suite sunset slides back", x509.SHA256WithRSA, map[AlgorithmID]time.Time{AlgRSASHA256: time.Unix(control-1000, 0)}, control - 1000},
		{"digest sunset slides back", x509.SHA256WithRSA, map[AlgorithmID]time.Time{AlgSHA256: time.Unix(control-2000, 0)}, control - 2000},
		{"ecdsa suite sunset", x509.ECDSAWithSHA384, map[AlgorithmID]time.Time{AlgECDSASHA384: time.Unix(control-3000, 0)}, control - 3000},
		{"unmapped algorithm no slide", x509.SignatureAlgorithm(9999), map[AlgorithmID]time.Time{AlgRSASHA256: time.Unix(control-1000, 0)}, control},
		{"earliest of two sunsets", x509.SHA256WithRSA, map[AlgorithmID]time.Time{AlgRSASHA256: time.Unix(control-1000, 0), AlgSHA256: time.Unix(control-5000, 0)}, control - 5000},
	}
	for _, tc := range cases {
		if got := slideForCryptoConstraints(time.Unix(control, 0), tc.alg, pol(tc.expiry)); !got.Equal(time.Unix(tc.want, 0)) {
			t.Errorf("%s: got %v, want %v", tc.name, got.Unix(), tc.want)
		}
	}
}

func TestSlideControlTimeCryptoConstraints(t *testing.T) {
	// White-box test of the §5.6.2.2 step-2d cryptographic-constraints slide. The chain certs and the
	// CRL are RSA-2048 (SHA256WithRSA), so AlgorithmExpiry on AlgRSASHA256 or AlgSHA256 bounds them.
	const sunsetMid = 1620000000 // 2021-05, between the CRL POE (gAts, 2020) and tNow (2023)
	ca, caKey := testCA(t)
	leaf, _ := issuedCert(t, "Crypto Slide Leaf", 90, false, ca, caKey, time.Unix(leafNB, 0), time.Unix(leafNA, 0))
	chain := []*x509.Certificate{leaf, ca}
	// A fresh, non-revoking CRL (nextUpdate after tNow) — no step-2c slide, isolating the 2d behaviour.
	fresh, err := x509.ParseRevocationList(revokingCRL(t, ca, caKey, time.Unix(crlThis, 0), time.Unix(revFuture, 0)))
	if err != nil {
		t.Fatal(err)
	}
	poe := newPOESet()
	poe.add(fresh.Raw, time.Unix(gAts, 0))
	slide := func(expiry map[AlgorithmID]time.Time) time.Time {
		v := &Verifier{Policy: func() Policy { p := DefaultPolicy(); p.AlgorithmExpiry = expiry; return p }(), Now: fixedNow(tNow)}
		got, ok := v.slideControlTime(chain, poe, []*x509.RevocationList{fresh}, nil, nil)
		if !ok {
			t.Fatal("slideControlTime: not ok")
		}
		return got
	}

	// No sunset configured ⇒ control never slides, stays at current time.
	if got := slide(nil); !got.Equal(time.Unix(tNow, 0)) {
		t.Errorf("no sunset: control = %v, want current time %v", got, time.Unix(tNow, 0))
	}
	// A sunset AFTER control-time (algorithm still reliable) ⇒ control must NOT move forward
	// (monotone-non-increasing invariant).
	if got := slide(map[AlgorithmID]time.Time{AlgRSASHA256: time.Unix(tNow+1000000, 0)}); !got.Equal(time.Unix(tNow, 0)) {
		t.Errorf("future sunset: control = %v, want unchanged current time %v (must never slide forward)", got, time.Unix(tNow, 0))
	}
	// A sunset BEFORE control-time on the suite URI ⇒ slide back to the sunset.
	if got := slide(map[AlgorithmID]time.Time{AlgRSASHA256: time.Unix(sunsetMid, 0)}); !got.Equal(time.Unix(sunsetMid, 0)) {
		t.Errorf("suite sunset: control = %v, want slid to sunset %v", got, time.Unix(sunsetMid, 0))
	}
	// The standalone digest URI also bounds the cert (SHA256WithRSA → {AlgRSASHA256, AlgSHA256}).
	if got := slide(map[AlgorithmID]time.Time{AlgSHA256: time.Unix(sunsetMid, 0)}); !got.Equal(time.Unix(sunsetMid, 0)) {
		t.Errorf("digest sunset: control = %v, want slid to sunset %v", got, time.Unix(sunsetMid, 0))
	}

	// Step 2d applies to the REVOCATION DATA's algorithm independently of the certificate's: sign a CRL
	// with SHA384WithRSA (the cert is SHA256WithRSA, same CA key) and configure a sunset only on the
	// CRL's algorithm. The slide must still fire — via selected.sigAlg, not cert.SignatureAlgorithm —
	// proving the revocation-data call site is load-bearing (the cert's algorithm has no sunset here).
	crl384, err := x509.ParseRevocationList(crlWithSigAlg(t, ca, caKey, x509.SHA384WithRSA, time.Unix(crlThis, 0), time.Unix(revFuture, 0)))
	if err != nil {
		t.Fatal(err)
	}
	if crl384.SignatureAlgorithm != x509.SHA384WithRSA {
		t.Fatalf("CRL signature algorithm = %v, want SHA384WithRSA", crl384.SignatureAlgorithm)
	}
	poe384 := newPOESet()
	poe384.add(crl384.Raw, time.Unix(gAts, 0))
	v384 := &Verifier{Policy: func() Policy {
		p := DefaultPolicy()
		p.AlgorithmExpiry = map[AlgorithmID]time.Time{AlgRSASHA384: time.Unix(sunsetMid, 0)}
		return p
	}(), Now: fixedNow(tNow)}
	if got, ok := v384.slideControlTime(chain, poe384, []*x509.RevocationList{crl384}, nil, nil); !ok || !got.Equal(time.Unix(sunsetMid, 0)) {
		t.Errorf("revocation-data sunset: control = %v (ok=%v), want slid to sunset %v via the CRL's algorithm", got, ok, time.Unix(sunsetMid, 0))
	}
}

func TestSlideControlTimeChainModel(t *testing.T) {
	// White-box test of the §5.6.2.2 step-2b model gating. A leaf revoked within validity (at revAt,
	// before tNow) by a fresh CRL: the shell model always slides control-time to the revocation time;
	// the chain model slides only for key compromise / unknown, not for administrative reasons.
	const revAt = gAts // 2020-09, within validity, before tNow (2023)
	ca, caKey := testCA(t)
	leaf, _ := issuedCert(t, "Chain Model Leaf", 91, false, ca, caKey, time.Unix(leafNB, 0), time.Unix(leafNA, 0))
	chain := []*x509.Certificate{leaf, ca}
	slide := func(model ValidationModel, reason int) time.Time {
		crl, err := x509.ParseRevocationList(revokingCRLWithReason(t, ca, caKey, time.Unix(revAt, 0), time.Unix(revFuture, 0), reason, leaf.SerialNumber))
		if err != nil {
			t.Fatal(err)
		}
		if got := crl.RevokedCertificateEntries[0].ReasonCode; got != reason {
			t.Fatalf("CRL reason code = %d, want %d (not round-tripped)", got, reason)
		}
		poe := newPOESet()
		poe.add(crl.Raw, time.Unix(revAt, 0))
		p := DefaultPolicy()
		p.ValidationModel = model
		v := &Verifier{Policy: p, Now: fixedNow(tNow)}
		got, ok := v.slideControlTime(chain, poe, []*x509.RevocationList{crl}, nil, nil)
		if !ok {
			t.Fatal("slideControlTime: not ok")
		}
		return got
	}
	// Shell model: slides to the revocation time regardless of reason.
	if got := slide(ShellModel, ocsp.Superseded); !got.Equal(time.Unix(revAt, 0)) {
		t.Errorf("shell/superseded: control = %v, want revocation time %v", got, time.Unix(revAt, 0))
	}
	// Chain model: an administrative (superseded) revocation does NOT slide — control stays at now.
	if got := slide(ChainModel, ocsp.Superseded); !got.Equal(time.Unix(tNow, 0)) {
		t.Errorf("chain/superseded: control = %v, want current time %v (no slide)", got, time.Unix(tNow, 0))
	}
	// Chain model: key compromise DOES slide.
	if got := slide(ChainModel, ocsp.KeyCompromise); !got.Equal(time.Unix(revAt, 0)) {
		t.Errorf("chain/keyCompromise: control = %v, want revocation time %v", got, time.Unix(revAt, 0))
	}
	// Chain model: an unspecified/unknown reason (code 0) slides (conservative).
	if got := slide(ChainModel, ocsp.Unspecified); !got.Equal(time.Unix(revAt, 0)) {
		t.Errorf("chain/unspecified: control = %v, want revocation time %v (unknown slides)", got, time.Unix(revAt, 0))
	}
}

func TestRevocationSlideTime(t *testing.T) {
	// Direct unit coverage of the §5.6.2.2-step-2b slide selection across both models and reason classes.
	rev := func(issuance, revTime int64, reason int) revInstance {
		return revInstance{issuance: time.Unix(issuance, 0), revoked: true, revTime: time.Unix(revTime, 0), revReason: reason}
	}
	good := func(issuance int64) revInstance { return revInstance{issuance: time.Unix(issuance, 0)} }
	tests := []struct {
		name      string
		model     ValidationModel
		insts     []revInstance
		wantSlide bool
		wantTime  int64
	}{
		{"shell: slides to the latest-ISSUED revoking instance's revTime", ShellModel,
			[]revInstance{rev(100, 50, ocsp.Superseded), rev(200, 150, ocsp.KeyCompromise)}, true, 150},
		{"shell: latest-issued wins regardless of order", ShellModel,
			[]revInstance{rev(200, 150, ocsp.KeyCompromise), rev(100, 50, ocsp.Superseded)}, true, 150},
		{"shell: no revoking instance → no slide", ShellModel, []revInstance{good(100)}, false, 0},
		{"chain: administrative reasons only → no slide", ChainModel,
			[]revInstance{rev(100, 50, ocsp.Superseded), rev(200, 150, ocsp.AffiliationChanged)}, false, 0},
		{"chain: key compromise → EARLIEST compromise revTime, ignoring a later admin revocation", ChainModel,
			[]revInstance{rev(300, 250, ocsp.KeyCompromise), rev(100, 80, ocsp.KeyCompromise), rev(400, 350, ocsp.Superseded)}, true, 80},
		{"chain: unspecified (unknown) reason slides", ChainModel,
			[]revInstance{rev(100, 90, ocsp.Unspecified)}, true, 90},
		{"chain: cACompromise slides", ChainModel,
			[]revInstance{rev(100, 70, ocsp.CACompromise)}, true, 70},
	}
	for _, tc := range tests {
		gotTime, gotSlide := revocationSlideTime(tc.model, tc.insts)
		if gotSlide != tc.wantSlide {
			t.Errorf("%s: slide = %v, want %v", tc.name, gotSlide, tc.wantSlide)
		} else if gotSlide && !gotTime.Equal(time.Unix(tc.wantTime, 0)) {
			t.Errorf("%s: time = %v, want %v", tc.name, gotTime, time.Unix(tc.wantTime, 0))
		}
	}
}

func TestSlideControlTimeChainModelMultiReason(t *testing.T) {
	// Chain model: a certificate revoked keyCompromise (early) AND later marked superseded must STILL
	// slide control-time to the compromise revocation time — a later administrative revocation cannot mask
	// the earlier key compromise.
	const (
		compromiseT = crlThis // 2020-03, keyCompromise revocation time / CRL issuance
		laterIssue  = gAts    // 2020-09, later superseded CRL issuance + revocation time
	)
	ca, caKey := testCA(t)
	leaf, _ := issuedCert(t, "MultiReason Leaf", 95, false, ca, caKey, time.Unix(leafNB, 0), time.Unix(leafNA, 0))
	chain := []*x509.Certificate{leaf, ca}
	crlCompromise, err := x509.ParseRevocationList(revokingCRLWithReason(t, ca, caKey, time.Unix(compromiseT, 0), time.Unix(revFuture, 0), ocsp.KeyCompromise, leaf.SerialNumber))
	if err != nil {
		t.Fatal(err)
	}
	crlSuperseded, err := x509.ParseRevocationList(revokingCRLWithReason(t, ca, caKey, time.Unix(laterIssue, 0), time.Unix(revFuture, 0), ocsp.Superseded, leaf.SerialNumber))
	if err != nil {
		t.Fatal(err)
	}
	poe := newPOESet()
	poe.add(crlCompromise.Raw, time.Unix(gAts, 0))
	poe.add(crlSuperseded.Raw, time.Unix(gAts, 0))
	p := DefaultPolicy()
	p.ValidationModel = ChainModel
	v := &Verifier{Policy: p, Now: fixedNow(tNow)}
	got, ok := v.slideControlTime(chain, poe, []*x509.RevocationList{crlSuperseded, crlCompromise}, nil, nil)
	if !ok || !got.Equal(time.Unix(compromiseT, 0)) {
		t.Errorf("control = %v (ok=%v), want the key-compromise time %v (a later superseded must not mask it)", got, ok, time.Unix(compromiseT, 0))
	}
}

func chainModelPolicy() Policy { p := DefaultPolicy(); p.ValidationModel = ChainModel; return p }

func TestChainModelSafe(t *testing.T) {
	// Direct unit coverage of the fail-safe predicate over its full input surface. A cert is "unsafe"
	// (rejected) if it carries ANY name/policy constraint this validator does not enforce — scanned by OID
	// because Go PARSES them (so they are absent from UnhandledCriticalExtensions) — or any unhandled
	// critical extension. Extensions are set on bare structs to exercise the logic without the fragility of
	// generating well-formed extension values.
	ext := func(oid asn1.ObjectIdentifier, critical bool) []pkix.Extension {
		return []pkix.Extension{{Id: oid, Critical: critical}}
	}
	tests := []struct {
		name string
		cert *x509.Certificate
		safe bool
	}{
		{"plain", &x509.Certificate{}, true},
		{"basicConstraints critical (handled)", &x509.Certificate{Extensions: ext(asn1.ObjectIdentifier{2, 5, 29, 19}, true)}, true},
		{"keyUsage critical (handled)", &x509.Certificate{Extensions: ext(asn1.ObjectIdentifier{2, 5, 29, 15}, true)}, true},
		{"unknown ext non-critical (ignorable)", &x509.Certificate{Extensions: ext(asn1.ObjectIdentifier{1, 2, 3, 4, 5}, false)}, true},
		{"nameConstraints critical", &x509.Certificate{Extensions: ext(asn1.ObjectIdentifier{2, 5, 29, 30}, true)}, false},
		{"nameConstraints non-critical", &x509.Certificate{Extensions: ext(asn1.ObjectIdentifier{2, 5, 29, 30}, false)}, false},
		{"policyConstraints", &x509.Certificate{Extensions: ext(asn1.ObjectIdentifier{2, 5, 29, 36}, true)}, false},
		{"policyMappings", &x509.Certificate{Extensions: ext(asn1.ObjectIdentifier{2, 5, 29, 33}, true)}, false},
		{"inhibitAnyPolicy", &x509.Certificate{Extensions: ext(asn1.ObjectIdentifier{2, 5, 29, 54}, true)}, false},
		{"unhandled critical extension", &x509.Certificate{UnhandledCriticalExtensions: []asn1.ObjectIdentifier{{1, 2, 3, 4, 5}}}, false},
		{"constraint among benign exts", &x509.Certificate{Extensions: append(ext(asn1.ObjectIdentifier{2, 5, 29, 19}, true), pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 54}})}, false},
	}
	for _, tc := range tests {
		if got := chainModelSafe(tc.cert); got != tc.safe {
			t.Errorf("%s: chainModelSafe = %v, want %v", tc.name, got, tc.safe)
		}
	}
}

func TestBuildPastChainModelNonOverlappingValidity(t *testing.T) {
	// The chain model accepts a chain whose certificate validity windows do not overlap at any single
	// instant: rootV1 (2008-2012) signed inter (2010-2020) in 2010, but by leaf.NotBefore (2014) rootV1
	// has EXPIRED. The shell model (all valid at one time) finds no chain; the chain model (each CA valid
	// when it issued the subordinate) does.
	rootV1, rootKey := caWithValidity(t, "Root V1", 1, time.Unix(1200000000, 0), time.Unix(1325000000, 0))                  // 2008-2012
	inter, interKey := issuedCert(t, "Inter", 2, true, rootV1, rootKey, time.Unix(1262000000, 0), time.Unix(1577000000, 0)) // 2010-2020
	leaf, _ := issuedCert(t, "Leaf", 3, false, inter, interKey, time.Unix(1390000000, 0), time.Unix(1450000000, 0))         // 2014-2015
	union := []*x509.Certificate{inter}

	if _, ok := (&Verifier{Roots: rootsOf(rootV1)}).buildPastChain(leaf, union); ok {
		t.Error("shell model must NOT find a chain (rootV1 expired by leaf.NotBefore)")
	}
	chain, ok := (&Verifier{Roots: rootsOf(rootV1), Policy: chainModelPolicy()}).buildPastChain(leaf, union)
	if !ok {
		t.Fatal("chain model must find the chain (each CA valid when it issued the subordinate)")
	}
	if len(chain) != 3 || !chain[0].Equal(leaf) || !chain[1].Equal(inter) || !chain[2].Equal(rootV1) {
		t.Errorf("chain = %d certs, want [leaf, inter, rootV1]", len(chain))
	}
}

func TestBuildPastChainModelMultiLevelNonOverlapping(t *testing.T) {
	// A 4-cert chain where the UPPER intermediate (inter2) expired before the leaf's issuance but was valid
	// when it issued inter1 — exercising findChainModelIssuer's per-link validity at an INTERMEDIATE link
	// (not just the root anchor). Shell fails (inter2 invalid at leaf.NotBefore); chain model succeeds.
	root, rootKey := caWithValidity(t, "ML Root", 20, time.Unix(1100000000, 0), time.Unix(1<<31, 0))                              // long-lived
	inter2, inter2Key := issuedCert(t, "Inter2", 21, true, root, rootKey, time.Unix(1200000000, 0), time.Unix(1300000000, 0))     // 2008-2011
	inter1, inter1Key := issuedCert(t, "Inter1", 22, true, inter2, inter2Key, time.Unix(1262000000, 0), time.Unix(1600000000, 0)) // 2010-2020, issued within inter2
	leaf, _ := issuedCert(t, "ML Leaf", 23, false, inter1, inter1Key, time.Unix(1400000000, 0), time.Unix(1450000000, 0))         // 2014, inter2 long expired
	pool := []*x509.Certificate{inter1, inter2}

	if _, ok := (&Verifier{Roots: rootsOf(root)}).buildPastChain(leaf, pool); ok {
		t.Error("shell model must NOT find a chain (inter2 expired by leaf.NotBefore)")
	}
	chain, ok := (&Verifier{Roots: rootsOf(root), Policy: chainModelPolicy()}).buildPastChain(leaf, pool)
	if !ok {
		t.Fatal("chain model must find the 4-cert chain (each CA valid at the time it issued the subordinate)")
	}
	if len(chain) != 4 || !chain[1].Equal(inter1) || !chain[2].Equal(inter2) || !chain[3].Equal(root) {
		t.Errorf("chain = %d certs, want 4 [leaf, inter1, inter2, root]", len(chain))
	}
}

func TestBuildPastChainModelUntrustedRoot(t *testing.T) {
	// No chain to a configured trust root → conservative no-chain (never a false PASS).
	realRoot, _ := caWithValidity(t, "Real Root", 24, time.Unix(1100000000, 0), time.Unix(1<<31, 0))
	otherRoot, otherKey := caWithValidity(t, "Other Root", 25, time.Unix(1100000000, 0), time.Unix(1<<31, 0))
	inter, interKey := issuedCert(t, "U Inter", 26, true, otherRoot, otherKey, time.Unix(1262000000, 0), time.Unix(1600000000, 0))
	leaf, _ := issuedCert(t, "U Leaf", 27, false, inter, interKey, time.Unix(1400000000, 0), time.Unix(1450000000, 0))
	if _, ok := (&Verifier{Roots: rootsOf(realRoot), Policy: chainModelPolicy()}).buildPastChain(leaf, []*x509.Certificate{inter, otherRoot}); ok {
		t.Error("chain model must not anchor to an untrusted root")
	}
}

func TestBuildPastChainModelStaleIntermediateSkipped(t *testing.T) {
	// A candidate intermediate that was NOT valid at the time it would have issued the leaf is not a valid
	// chain-model issuer — with no other candidate the builder fails safe.
	root, rootKey := caWithValidity(t, "S Root", 28, time.Unix(1100000000, 0), time.Unix(1<<31, 0))
	// Intermediate expired in 2011, but the leaf claims a 2014 notBefore (it could not have been issued by
	// this intermediate while the intermediate was valid).
	inter, interKey := issuedCert(t, "Stale Inter", 29, true, root, rootKey, time.Unix(1200000000, 0), time.Unix(1300000000, 0)) // 2008-2011
	leaf, _ := issuedCert(t, "S Leaf", 30, false, inter, interKey, time.Unix(1400000000, 0), time.Unix(1450000000, 0))           // 2014
	if _, ok := (&Verifier{Roots: rootsOf(root), Policy: chainModelPolicy()}).buildPastChain(leaf, []*x509.Certificate{inter}); ok {
		t.Error("chain model must reject an issuer not valid when it issued the subordinate")
	}
}

func TestBuildPastChainModelRejectsRootNameConstraints(t *testing.T) {
	// SAFETY (review-closed hole): x509.Verify applies a root's name constraints only to the immediate
	// subordinate, not the lower certs, so a chain whose ROOT carries name constraints must be rejected.
	// The intermediate/leaf carry no DNS name, so x509.Verify(inter, {root}) PASSES the constraint
	// vacuously — only chainModelSafe(root) rejects the chain.
	root, rootKey := rootWithNameConstraints(t, 31, time.Unix(1100000000, 0), time.Unix(1<<31, 0))
	inter, interKey := issuedCert(t, "RNC Inter", 32, true, root, rootKey, time.Unix(1262000000, 0), time.Unix(1600000000, 0))
	leaf, _ := issuedCert(t, "RNC Leaf", 33, false, inter, interKey, time.Unix(1400000000, 0), time.Unix(1450000000, 0))
	if _, ok := (&Verifier{Roots: rootsOf(root), Policy: chainModelPolicy()}).buildPastChain(leaf, []*x509.Certificate{inter}); ok {
		t.Error("chain model must reject a chain whose ROOT carries name constraints")
	}
}

func TestBuildPastChainModelRejectsIssuerDNCollision(t *testing.T) {
	// SECURITY: a matching issuer DN must NOT alone authenticate the issuer. A decoy CA that shares the
	// real issuer's subject DN (and chains to the trust root) but did NOT sign the leaf must be rejected
	// by the CheckSignatureFrom (key) check — otherwise an unsigned leaf would validate through the decoy.
	root, rootKey := caWithValidity(t, "DN Root", 50, time.Unix(1100000000, 0), time.Unix(1<<31, 0))
	realInter, realKey := issuedCert(t, "Shared Issuer", 51, true, root, rootKey, time.Unix(1262000000, 0), time.Unix(1600000000, 0))
	leaf, _ := issuedCert(t, "DN Leaf", 52, false, realInter, realKey, time.Unix(1400000000, 0), time.Unix(1450000000, 0))
	// Decoy: same subject DN ("Shared Issuer"), also root-issued, but a different key — did not sign leaf.
	decoy, _ := issuedCert(t, "Shared Issuer", 53, true, root, rootKey, time.Unix(1262000000, 0), time.Unix(1600000000, 0))
	if _, ok := (&Verifier{Roots: rootsOf(root), Policy: chainModelPolicy()}).buildPastChain(leaf, []*x509.Certificate{decoy}); ok {
		t.Error("chain model must reject a DN-collision decoy that did not sign the subordinate")
	}
}

func TestBuildPastChainModelTerminatesOnCycle(t *testing.T) {
	// Two cross-signed CAs that name each other as issuer must not hang the builder: the seen-set breaks
	// the cycle and the path-length bound terminates with no chain (neither is anchored to a trust root).
	a, b, aKey := crossSignedPair(t)
	leaf, _ := issuedCert(t, "Cycle Leaf", 42, false, a, aKey, time.Unix(1300000000, 0), time.Unix(1400000000, 0))
	root, _ := caWithValidity(t, "Unrelated Root", 43, time.Unix(1100000000, 0), time.Unix(1<<31, 0))
	if _, ok := (&Verifier{Roots: rootsOf(root), Policy: chainModelPolicy()}).buildPastChain(leaf, []*x509.Certificate{a, b}); ok {
		t.Error("chain model must terminate with no chain on a cross-signing cycle")
	}
}

func TestBuildPastChainModelRejectsNameConstraints(t *testing.T) {
	// SAFETY: a CA carrying name constraints (which the manual chain-model validator does not enforce)
	// must make the builder fail safe (no chain), not validate the leaf outside the constrained scope.
	rootV1, rootKey := caWithValidity(t, "NC Root", 4, time.Unix(1200000000, 0), time.Unix(1325000000, 0))
	inter, interKey := ncIntermediate(t, rootV1, rootKey, 5, time.Unix(1262000000, 0), time.Unix(1577000000, 0))
	leaf, _ := issuedCert(t, "NC Leaf", 6, false, inter, interKey, time.Unix(1390000000, 0), time.Unix(1450000000, 0))
	if _, ok := (&Verifier{Roots: rootsOf(rootV1), Policy: chainModelPolicy()}).buildPastChain(leaf, []*x509.Certificate{inter}); ok {
		t.Error("chain model must fail safe (no chain) when a CA carries name constraints")
	}
}

func TestBuildPastChainModelRejectsPolicyConstraints(t *testing.T) {
	// SAFETY (review H1): a CA carrying critical policyConstraints (requireExplicitPolicy) — which the
	// shell model (x509.Verify) enforces but this validator does not — must make the chain-model builder
	// fail safe. Go PARSES this extension, so it is NOT in UnhandledCriticalExtensions; only the OID scan
	// rejects it. Without the fix the chain model would be strictly weaker than the shell model.
	root, rootKey := caWithValidity(t, "PC Root", 11, time.Unix(1200000000, 0), time.Unix(1325000000, 0))
	pc, pcKey := policyConstraintCA(t, root, rootKey, 12, time.Unix(1262000000, 0), time.Unix(1577000000, 0))
	leaf, _ := issuedCert(t, "PC Leaf", 13, false, pc, pcKey, time.Unix(1390000000, 0), time.Unix(1450000000, 0))
	if _, ok := (&Verifier{Roots: rootsOf(root), Policy: chainModelPolicy()}).buildPastChain(leaf, []*x509.Certificate{pc}); ok {
		t.Error("chain model must fail safe (no chain) when a CA carries policy constraints")
	}
}

func TestBuildPastChainModelEnforcesPathLen(t *testing.T) {
	// A CA with pathLenConstraint = 0 may issue only end-entity certificates, not a sub-CA. A chain
	// [leaf, subCA, pathLen0CA, root] must be rejected (one intermediate below pathLen0CA).
	root, rootKey := caWithValidity(t, "PL Root", 7, time.Unix(1200000000, 0), time.Unix(1<<31, 0))
	pl0, pl0Key := pathLen0CA(t, root, rootKey, 8, time.Unix(1262000000, 0), time.Unix(1<<31, 0))
	subCA, subKey := issuedCert(t, "Sub CA", 9, true, pl0, pl0Key, time.Unix(1300000000, 0), time.Unix(1<<31, 0))
	leaf, _ := issuedCert(t, "PL Leaf", 10, false, subCA, subKey, time.Unix(1390000000, 0), time.Unix(1450000000, 0))
	if _, ok := (&Verifier{Roots: rootsOf(root), Policy: chainModelPolicy()}).buildPastChain(leaf, []*x509.Certificate{subCA, pl0}); ok {
		t.Error("chain model must reject a chain that violates a pathLen=0 constraint")
	}
}

func TestValidationModelDefaultIsShell(t *testing.T) {
	// The zero value of ValidationModel is ShellModel, so every existing Policy keeps the established
	// (always-slide) behavior — a chain model must be opted into explicitly.
	if DefaultPolicy().ValidationModel != ShellModel {
		t.Errorf("DefaultPolicy().ValidationModel = %d, want ShellModel (0)", DefaultPolicy().ValidationModel)
	}
	var zero ValidationModel
	if zero != ShellModel {
		t.Errorf("zero ValidationModel = %d, want ShellModel", zero)
	}
	if !slidesOnRevocation(zero, ocsp.Superseded) {
		t.Error("zero-value (shell) model must slide on an administrative revocation")
	}
}

func TestSelectRevocationForSliding(t *testing.T) {
	// White-box test of the §5.6.2.2 step-2a selection guard: revocation data is usable only when it is
	// proven (by the POE set) to have existed at or before control-time and was issued before it.
	ca, caKey := testCA(t)
	leaf, _ := issuedCert(t, "Sliding Leaf", 60, false, ca, caKey, time.Unix(leafNB, 0), time.Unix(leafNA, 0))
	crlDER := revokingCRL(t, ca, caKey, time.Unix(crlThis, 0), time.Unix(crlNext, 0)) // covers issuer, revokes nothing
	crl, err := x509.ParseRevocationList(crlDER)
	if err != nil {
		t.Fatal(err)
	}
	control := time.Unix(tNow, 0)

	// No POE for the CRL ⇒ not selected.
	if got := selectRevocationForSliding(leaf, ca, []*x509.RevocationList{crl}, nil, newPOESet(), control); len(got) != 0 {
		t.Errorf("a CRL with no proof of existence must not be selected; got %d instances", len(got))
	}
	// A POE at or before control-time ⇒ selected (and reported not-revoked).
	poe := newPOESet()
	poe.add(crl.Raw, time.Unix(gAts, 0))
	got := selectRevocationForSliding(leaf, ca, []*x509.RevocationList{crl}, nil, poe, control)
	if len(got) != 1 || got[0].revoked {
		t.Errorf("a CRL with a POE must be selected (not revoked); got %+v", got)
	}
	// Issued at/after control-time ⇒ not selected, even with a POE before control-time.
	early := newPOESet()
	early.add(crl.Raw, time.Unix(crlThis-2, 0))
	if got := selectRevocationForSliding(leaf, ca, []*x509.RevocationList{crl}, nil, early, time.Unix(crlThis-1, 0)); len(got) != 0 {
		t.Errorf("a CRL issued at/after control-time must not be selected; got %d instances", len(got))
	}
}

func TestLTAStep5cRecoversExpiredTSACert(t *testing.T) {
	// §5.6.3 step 5c: the FIRST archive timestamp's TSA certificate has EXPIRED by current time, but a
	// later archive timestamp (whose TSA certificate is still valid now) was created while the first's was
	// still valid — proving the first existed within its TSA-certificate validity, so it is recovered and
	// its (earlier) signature-value POE is established. Without step-5c the first archive timestamp would
	// be untrusted and best-signature-time would be the later timestamp's.
	// TSA-leaf-1 must still be valid at the REAL wall-clock time (the test TSA stamps a CMS signing time
	// of time.Now()), but EXPIRED at the verifier's fixed clock — so its NotAfter sits between real-now
	// and verifierNow.
	const (
		vnb         = 1500000000 // TSA-leaf-1 valid 2017-07 ..
		vexp        = 1900000000 // .. 2030-03 (after real-now, before verifierNow)
		gAts1       = 1550000000 // archive timestamp 1 (2019-02), within TSA-leaf-1 validity
		gAts2       = 1580000000 // archive timestamp 2 (2020-01), still within TSA-leaf-1 validity, after gAts1
		verifierNow = 2000000000 // 2033-05, after TSA-leaf-1 expiry
	)
	signCA, signCAKey := testCA(t)
	leaf, leafKey := testLeaf(t, signCA, signCAKey)
	tsaCA, tsaCAKey := testCA(t)
	tsaRoots := rootsOf(tsaCA)
	tsaExpiring := tsaWithLeaf(t, tsaCA, tsaCAKey, tsaRoots, 0x701, time.Unix(vnb, 0), time.Unix(vexp, 0))
	tsaValid := tsaWithLeaf(t, tsaCA, tsaCAKey, tsaRoots, 0x702, time.Unix(0, 0), time.Unix(1<<31, 0))

	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	tsaExpiring.now = time.Unix(gAts1, 0)
	if err := Extend(doc, sigEl, LevelLTA, ExtendOptions{TSA: tsaExpiring}); err != nil {
		t.Fatalf("extend LTA (archive 1): %v", err)
	}
	tsaValid.now = time.Unix(gAts2, 0)
	if err := Extend(doc, sigEl, LevelLTA, ExtendOptions{TSA: tsaValid}); err != nil {
		t.Fatalf("extend LTA (archive 2): %v", err)
	}
	v := &Verifier{Roots: rootsOf(signCA), TSARoots: tsaRoots, Now: fixedNow(verifierNow)}
	ctx, ok := v.buildLTAContext(doc, sigEl)
	if !ok {
		t.Fatal("buildLTAContext: not ok")
	}
	if !ctx.bestSig.Equal(time.Unix(gAts1, 0)) {
		t.Errorf("best-signature-time = %v, want %v (step-5c must recover the expired-TSA archive timestamp's earlier POE)", ctx.bestSig, time.Unix(gAts1, 0))
	}
}

func TestLTAArchiveTimestampRejectsRevokedTSAFromValidationData(t *testing.T) {
	const verifierNow = 1710000000
	signCA, signCAKey := testCA(t)
	leaf, leafKey := testLeaf(t, signCA, signCAKey)
	tsa := newTestTSA(t)
	tsa.now = time.Unix(gAts, 0)

	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	crlDER := revokingCRL(t, tsa.caCert, tsa.caKey, tsa.now.Add(-time.Hour), time.Unix(verifierNow, 0).Add(time.Hour), tsa.cert.SerialNumber)
	if err := Extend(doc, sigEl, LevelLTA, ExtendOptions{TSA: tsa, TimeStampValidationData: &ValidationData{CRLs: [][]byte{crlDER}}}); err != nil {
		t.Fatalf("extend LTA: %v", err)
	}

	v := &Verifier{Roots: rootsOf(signCA), TSARoots: tsa.roots, Now: fixedNow(verifierNow)}
	ctx, ok := v.buildLTAContext(doc, sigEl)
	if !ok {
		t.Fatal("buildLTAContext: not ok")
	}
	if ctx.bestSig.Equal(tsa.now) {
		t.Fatalf("archive timestamp from a revoked TSA certificate established POE at %v", ctx.bestSig)
	}
}

func TestLTAStep5cLateCoverDoesNotRecover(t *testing.T) {
	// §5.6.3 step 5c safety boundary: a later trusted covering archive timestamp recovers an expired-TSA
	// timestamp ONLY if its generation time falls WITHIN the expired token's TSA-certificate validity.
	// Here the covering archive's generation time is AFTER TSA-leaf-1's expiry, so it proves the first
	// existed only when its certificate was already expired — no recovery. best-signature-time is then the
	// covering archive's time, not the (earlier) expired one's.
	const (
		vnb         = 1500000000
		vexp1       = 1900000000 // TSA-leaf-1 expiry (2030-03), after real-now
		gAts1       = 1550000000 // archive 1 (2019), within TSA-leaf-1 validity
		gAts2       = 1950000000 // archive 2 (2031-10), AFTER TSA-leaf-1 expiry
		verifierNow = 2000000000 // 2033, after both
	)
	signCA, signCAKey := testCA(t)
	leaf, leafKey := testLeaf(t, signCA, signCAKey)
	tsaCA, tsaCAKey := testCA(t)
	tsaRoots := rootsOf(tsaCA)
	tsaExpiring := tsaWithLeaf(t, tsaCA, tsaCAKey, tsaRoots, 0x721, time.Unix(vnb, 0), time.Unix(vexp1, 0))
	tsaValid := tsaWithLeaf(t, tsaCA, tsaCAKey, tsaRoots, 0x722, time.Unix(0, 0), time.Unix(1<<31, 0))
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	tsaExpiring.now = time.Unix(gAts1, 0)
	if err := Extend(doc, sigEl, LevelLTA, ExtendOptions{TSA: tsaExpiring}); err != nil {
		t.Fatalf("extend LTA (archive 1): %v", err)
	}
	tsaValid.now = time.Unix(gAts2, 0)
	if err := Extend(doc, sigEl, LevelLTA, ExtendOptions{TSA: tsaValid}); err != nil {
		t.Fatalf("extend LTA (archive 2): %v", err)
	}
	v := &Verifier{Roots: rootsOf(signCA), TSARoots: tsaRoots, Now: fixedNow(verifierNow)}
	ctx, ok := v.buildLTAContext(doc, sigEl)
	if !ok {
		t.Fatal("buildLTAContext: not ok")
	}
	if !ctx.bestSig.Equal(time.Unix(gAts2, 0)) {
		t.Errorf("best-signature-time = %v, want %v (a cover after the expired cert's validity must NOT recover the first archive timestamp)", ctx.bestSig, time.Unix(gAts2, 0))
	}
}

func TestLTAExpiredTSANotRecoveredWithoutPOE(t *testing.T) {
	// Faithful §5.4 current-time validation: an archive timestamp whose TSA certificate has EXPIRED by
	// current time, with NO later archive timestamp to provide a step-5c POE, must NOT be trusted — its
	// generation time is not a POE. (Under the old genTime-validation model it would be wrongly trusted at
	// its own generation time.) So it contributes no signature-value POE, and best-signature-time stays at
	// current time.
	const (
		vnb         = 1500000000
		vexp        = 1900000000 // after real-now, before verifierNow
		gAts        = 1550000000
		verifierNow = 2000000000 // after the TSA leaf expiry
	)
	signCA, signCAKey := testCA(t)
	leaf, leafKey := testLeaf(t, signCA, signCAKey)
	tsaCA, tsaCAKey := testCA(t)
	tsaRoots := rootsOf(tsaCA)
	tsaExpiring := tsaWithLeaf(t, tsaCA, tsaCAKey, tsaRoots, 0x711, time.Unix(vnb, 0), time.Unix(vexp, 0))
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	tsaExpiring.now = time.Unix(gAts, 0)
	if err := Extend(doc, sigEl, LevelLTA, ExtendOptions{TSA: tsaExpiring}); err != nil {
		t.Fatalf("extend LTA: %v", err)
	}
	v := &Verifier{Roots: rootsOf(signCA), TSARoots: tsaRoots, Now: fixedNow(verifierNow)}
	ctx, ok := v.buildLTAContext(doc, sigEl)
	if !ok {
		t.Fatal("buildLTAContext: not ok")
	}
	if !ctx.bestSig.Equal(time.Unix(verifierNow, 0)) {
		t.Errorf("best-signature-time = %v, want current time %v (an expired-TSA archive timestamp with no POE must not be trusted)", ctx.bestSig, time.Unix(verifierNow, 0))
	}
}

func TestLTAPassedPassthrough(t *testing.T) {
	// A signature whose certificate is still valid validates at §5.5 (TOTAL-PASSED); the §5.6 process
	// returns it unchanged.
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey) // wide-open validity
	tsa := newTestTSA(t)
	crl := revokingCRL(t, ca, caKey, time.Unix(crlThis, 0), time.Unix(revFuture, 0))
	doc, sigEl := signBLTA(t, leaf, leafKey, tsa, gSts, crl, gAts)
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Now: fixedNow(tNow)}
	if rep := v.Validate(doc, sigEl, ProcessArchival); rep.Indication != Passed {
		t.Fatalf("valid B-LTA: got %s/%s, want TOTAL-PASSED (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

func TestLTAExternalRevocationInPOESet(t *testing.T) {
	// §5.6: verifier-supplied revocation data (not embedded in the signature) joins the LTA POE set
	// with a current-time POE so it can participate in validation-time sliding / past-cert validation.
	leaf, leafKey, ca, caKey := expiredLeaf(t)
	tsa := newTestTSA(t)
	embedded := revokingCRL(t, ca, caKey, time.Unix(crlThis, 0), time.Unix(crlNext, 0))
	doc, sigEl := signBLTA(t, leaf, leafKey, tsa, gSts, embedded, gAts)
	extCRL := revokingCRL(t, ca, caKey, time.Unix(crlThis, 0), time.Unix(revFuture, 0)) // distinct DER
	extParsed, err := x509.ParseRevocationList(extCRL)
	if err != nil {
		t.Fatal(err)
	}
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, CRLs: []*x509.RevocationList{extParsed}, Now: fixedNow(tNow)}
	ctx, ok := v.buildLTAContext(doc, sigEl)
	if !ok {
		t.Fatal("buildLTAContext: not ok")
	}
	if len(ctx.crls) < 2 {
		t.Fatalf("got %d CRLs in the LTA context, want the embedded + the verifier-supplied one", len(ctx.crls))
	}
	if got, ok := ctx.poe.poe(extParsed.Raw); !ok || !got.Equal(time.Unix(tNow, 0)) {
		t.Errorf("verifier CRL POE: got %v (set=%v), want current time %v", got, ok, time.Unix(tNow, 0))
	}
}
