package xmldsig

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/beevik/etree"
	"golang.org/x/crypto/ocsp"
)

// TestLTVForbiddenAlgorithmNotRecovered guards against a false-PASS in the §5.5/§5.6 crypto recovery.
// An algorithm the policy forbids fails the Basic gate (checkAlgorithms) BEFORE the signature value is
// ever verified, surfacing as INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE_NO_POE. The recovery re-runs
// checkCryptoConstraintsAt, which must re-reject the SAME algorithm classes the gate does — including
// a forbidden CANONICALIZATION or TRANSFORM (an earlier version checked only sig/digest, letting such
// a signature recover to PASSED with no cryptographic verification at all). The signature value is
// tampered here so that no honest path could ever pass: any PASSED is a verification bypass.
func TestLTVForbiddenAlgorithmNotRecovered(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	notPassed := func(t *testing.T, label string, rep *ValidationReport) {
		t.Helper()
		if rep.Indication == Passed {
			t.Errorf("%s: forbidden-algorithm signature recovered to PASSED (false-PASS): %s/%s", label, rep.Indication, rep.SubIndication)
		}
	}
	tamper := func(t *testing.T, sigEl *etree.Element) {
		t.Helper()
		sv := childElem(sigEl, NamespaceDS, "SignatureValue")
		if sv == nil || len(sv.Text()) < 4 {
			t.Fatal("no usable SignatureValue to tamper")
		}
		sv.SetText("AAAA" + sv.Text()[4:])
	}
	cases := []struct {
		name string
		sign func(doc *etree.Document) (*etree.Element, error)
		pol  func() Policy
	}{
		{
			name: "forbidden_canonicalization",
			sign: func(doc *etree.Document) (*etree.Element, error) {
				return (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, Canonicalization: AlgC14N10,
					XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0)}}).SignEnveloped(doc, doc.Root())
			},
			pol: func() Policy {
				p := DefaultPolicy()
				p.Canonicalization = map[AlgorithmID]bool{AlgExcC14N: true, AlgExcC14NWithComments: true}
				return p
			},
		},
		{
			name: "forbidden_transform",
			sign: func(doc *etree.Document) (*etree.Element, error) {
				return (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf},
					XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0)}}).SignEnveloped(doc, doc.Root())
			},
			pol: func() Policy {
				p := DefaultPolicy()
				delete(p.Transform, AlgEnvelopedSignature) // the signature's reference uses it
				return p
			},
		},
		{
			// Isolates the SignedInfo-CanonicalizationMethod re-check: switch ONLY the SignedInfo c14n to
			// a forbidden algorithm, leaving the (exclusive) reference transforms allowed, so the
			// transform re-check cannot mask a regression in the c14n-method re-check.
			name: "forbidden_signedinfo_c14n_isolated",
			sign: func(doc *etree.Document) (*etree.Element, error) {
				sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf},
					XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0)}}).SignEnveloped(doc, doc.Root())
				if err != nil {
					return nil, err
				}
				cm := childElem(childElem(sigEl, NamespaceDS, elemSignedInfo), NamespaceDS, elemCanonicalizationMethod)
				cm.CreateAttr(attrAlgorithm, string(AlgC14N10)) // C14N10 is forbidden by the policy below
				return sigEl, nil
			},
			pol: func() Policy {
				p := DefaultPolicy()
				delete(p.Canonicalization, AlgC14N10)
				delete(p.Transform, AlgC14N10)
				return p
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := parseDoc(t, `<doc><content>x</content></doc>`)
			sigEl, err := tc.sign(doc)
			if err != nil {
				t.Fatal(err)
			}
			tamper(t, sigEl)
			v := &Verifier{Roots: rootsOf(ca), Policy: tc.pol(), Now: fixedNow(tNow)}
			notPassed(t, "Basic", v.Validate(doc, sigEl, ProcessBasic))
			notPassed(t, "LTV", v.Validate(doc, sigEl, ProcessWithTime))
			notPassed(t, "LTA", v.Validate(doc, sigEl, ProcessArchival))
		})
	}
}

// TestLTVForbiddenCertDigestMethodNotRecovered guards the §5.5/§5.6 recovery against accepting a
// SigningCertificate binding computed under a policy-forbidden digest method. The signature verifies
// cryptographically (its SignedInfo algorithms are all allowed), but checkSigningCertificateBinding
// rejects the SHA-1 CertDigest under the strict default policy → INDETERMINATE/
// CRYPTO_CONSTRAINTS_FAILURE_NO_POE. The recovery must NOT clear it: the CertDigest method is signed
// content and is still off the allow-list at best-signature-time.
func TestLTVForbiddenCertDigestMethodNotRecovered(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf},
		XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0), CertDigestMethod: AlgSHA1}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	v := &Verifier{Roots: rootsOf(ca), Now: fixedNow(tNow)} // strict default policy: SHA-1 not allowed
	if rep := v.Validate(doc, sigEl, ProcessBasic); rep.Indication == Passed {
		t.Fatalf("Basic unexpectedly PASSED with a SHA-1 CertDigest")
	}
	for _, tc := range []struct {
		name string
		rep  *ValidationReport
	}{
		{"LTV", v.Validate(doc, sigEl, ProcessWithTime)},
		{"LTA", v.Validate(doc, sigEl, ProcessArchival)},
	} {
		if tc.rep.Indication == Passed {
			t.Errorf("%s recovered a forbidden SHA-1 CertDigest binding to PASSED: %s/%s", tc.name, tc.rep.Indication, tc.rep.SubIndication)
		}
	}
}

// TestForbiddenTimestampC14NRejectedEndToEnd pins the L1 fix end to end: a B-T signature whose
// SignatureTimeStamp is canonicalized with an algorithm the verifier's policy forbids (but which the
// signer legitimately chose) is rejected — VerifyXAdES hard-fails with ErrAlgorithmNotAllowed and the
// §5.3 Basic process does not report PASSED — rather than the unsigned timestamp container selecting a
// canonicalization the policy excludes (INV-ALG-ALLOWLIST). A control policy that permits the
// timestamp's c14n verifies the same signature cleanly, proving the rejection is the c14n gate and not
// an unrelated failure.
func TestForbiddenTimestampC14NRejectedEndToEnd(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).
		SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	tsa := newTestTSA(t)
	tsa.now = time.Unix(tEarly, 0)
	// The SignatureTimeStamp is canonicalized with C14N 1.1 — recognized, but not the exclusive
	// default the SignedInfo/references use.
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa, Canonicalization: AlgC14N11}); err != nil {
		t.Fatal(err)
	}

	// Control: a policy that allows C14N 1.1 verifies the B-T signature cleanly.
	allow := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Now: fixedNow(tNow)}
	if _, err := allow.VerifyXAdES(doc, sigEl); err != nil {
		t.Fatalf("control (c14n allowed): VerifyXAdES unexpected error %v", err)
	}
	if rep := allow.Validate(doc, sigEl, ProcessBasic); rep.Indication != Passed {
		t.Fatalf("control: got %s/%s, want PASSED", rep.Indication, rep.SubIndication)
	}

	// Deny: a policy that forbids C14N 1.1 but still allows the exclusive c14n the SignedInfo and
	// reference transforms use. The forbidden timestamp c14n must reject, not be silently honored.
	pol := DefaultPolicy()
	pol.Canonicalization = map[AlgorithmID]bool{AlgExcC14N: true, AlgExcC14NWithComments: true}
	deny := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Policy: pol, Now: fixedNow(tNow)}
	if _, err := deny.VerifyXAdES(doc, sigEl); !errors.Is(err, ErrAlgorithmNotAllowed) {
		t.Fatalf("forbidden timestamp c14n: VerifyXAdES got %v, want ErrAlgorithmNotAllowed", err)
	}
	if rep := deny.Validate(doc, sigEl, ProcessBasic); rep.Indication == Passed {
		t.Fatalf("forbidden timestamp c14n: Validate must not be PASSED, got %s/%s",
			rep.Indication, rep.SubIndication)
	}
}

// revokedOCSPAt mints an OCSP response (signed by the issuer itself) revoking serial at revokedAt,
// fresh through revFuture.
func revokedOCSPAt(t *testing.T, issuer *x509.Certificate, issuerKey *rsa.PrivateKey, serial *big.Int, revokedAt time.Time) []byte {
	t.Helper()
	tmpl := ocsp.Response{
		Status: ocsp.Revoked, SerialNumber: serial,
		RevokedAt: revokedAt, RevocationReason: ocsp.Unspecified,
		ThisUpdate: revokedAt, NextUpdate: time.Unix(revFuture, 0), ProducedAt: revokedAt,
	}
	der, err := ocsp.CreateResponse(issuer, issuer, tmpl, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// holdingCRL mints a CRL signed by issuer that suspends serial (certificateHold) at the given time.
func holdingCRL(t *testing.T, issuer *x509.Certificate, issuerKey *rsa.PrivateKey, at time.Time, serial *big.Int) []byte {
	t.Helper()
	tmpl := &x509.RevocationList{
		Number: big.NewInt(13), ThisUpdate: at, NextUpdate: time.Unix(revFuture, 0),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: serial, RevocationTime: at, ReasonCode: crlReasonCertificateHold},
		},
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, issuer, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// btLtRevoked builds a B-T (SignatureTimeStamp at tsTime) signature over a leaf issued by a fresh CA,
// then embeds a CRL revoking that leaf at revTime (XAdES B-LT). It returns the document, the
// signature element, the CA roots and the TSA roots. The leaf has a wide-open validity window, so the
// only time-sensitive factor is the revocation.
func btLtRevoked(t *testing.T, tsTime, revTime time.Time) (*etree.Document, *etree.Element, *x509.CertPool, *x509.CertPool) {
	t.Helper()
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).
		SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	tsa := newTestTSA(t)
	tsa.now = tsTime
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatalf("extend T: %v", err)
	}
	crl := revokingCRL(t, ca, caKey, revTime, time.Unix(revFuture, 0), leaf.SerialNumber)
	extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{crl}})
	return doc, sigEl, rootsOf(ca), tsa.roots
}

// fixedNow returns a Now func pinned to t (so certificate/revocation time checks are deterministic).
func fixedNow(sec int64) func() time.Time {
	return func() time.Time { return time.Unix(sec, 0) }
}

const (
	tEarly = 1600000000 // 2020-09
	tMid   = 1660000000 // 2022-08
	tNow   = 1690000000 // 2023-07
	tLate  = 1730000000 // 2024-10 (after tNow)
	// A CRL issued before best-signature-time whose nextUpdate falls between best-signature-time
	// (tEarly) and current time (tNow): stale at tNow, fresh at tEarly.
	tStaleThis = 1500000000 // 2017-07 (thisUpdate, before tEarly)
	tStaleNext = 1650000000 // 2022-04 (nextUpdate, in (tEarly, tNow))
)

func TestLTVRecoversRevokedAfterTimestamp(t *testing.T) {
	// The signature was timestamped (tEarly) BEFORE the certificate was revoked (tMid): the §5.5
	// process recovers the INDETERMINATE/REVOKED_NO_POE to TOTAL-PASSED (EN 319 102-1 §5.5.4 step 4)a).
	doc, sigEl, roots, tsaRoots := btLtRevoked(t, time.Unix(tEarly, 0), time.Unix(tMid, 0))
	v := &Verifier{Roots: roots, TSARoots: tsaRoots, Now: fixedNow(tNow)}

	if rep := v.Validate(doc, sigEl, ProcessBasic); rep.Indication != Indeterminate || rep.SubIndication != RevokedNoPOE {
		t.Fatalf("basic: got %s/%s, want INDETERMINATE/REVOKED_NO_POE (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
	rep := v.Validate(doc, sigEl, ProcessWithTime)
	if rep.Indication != Passed {
		t.Fatalf("LTV: got %s/%s, want TOTAL-PASSED (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
	if !rep.HasBestSignatureTime || !rep.BestSignatureTime.Equal(time.Unix(tEarly, 0)) {
		t.Errorf("best-signature-time: got %v (set=%v), want %v", rep.BestSignatureTime, rep.HasBestSignatureTime, time.Unix(tEarly, 0))
	}
}

func TestLTVRecoversRevokedAfterTimestampRequireRevocation(t *testing.T) {
	// Same recovery, but with RequireRevocation: this exercises the §5.2.5 freshness re-check at
	// best-signature-time (§5.5.4 step 6). The revoking CRL's thisUpdate (tMid) is AFTER
	// best-signature-time (tEarly); the freshness predicate has no lower bound, so the data is fresh
	// with respect to best-signature-time and the signature recovers to TOTAL-PASSED. (With the old
	// future-thisUpdate guard this returned INDETERMINATE/TRY_LATER.)
	doc, sigEl, roots, tsaRoots := btLtRevoked(t, time.Unix(tEarly, 0), time.Unix(tMid, 0))
	v := &Verifier{Roots: roots, TSARoots: tsaRoots, RequireRevocation: true, Now: fixedNow(tNow)}
	if rep := v.Validate(doc, sigEl, ProcessWithTime); rep.Indication != Passed {
		t.Fatalf("LTV+RequireRevocation: got %s/%s, want TOTAL-PASSED (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

func TestLTVKeepsRevokedBeforeTimestamp(t *testing.T) {
	// The certificate was revoked (tEarly) BEFORE the signature was timestamped (tMid): the signature
	// was made with an already-revoked certificate, so the §5.5 process keeps INDETERMINATE/REVOKED
	// (§5.5.4 step 4)a)b).
	doc, sigEl, roots, tsaRoots := btLtRevoked(t, time.Unix(tMid, 0), time.Unix(tEarly, 0))
	v := &Verifier{Roots: roots, TSARoots: tsaRoots, Now: fixedNow(tNow)}
	rep := v.Validate(doc, sigEl, ProcessWithTime)
	if rep.Indication != Indeterminate || rep.SubIndication != RevokedNoPOE {
		t.Fatalf("LTV: got %s/%s, want INDETERMINATE/REVOKED_NO_POE (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

func TestLTVNoRecoveryWithoutTrustedTimestamp(t *testing.T) {
	doc, sigEl, roots, _ := btLtRevoked(t, time.Unix(tEarly, 0), time.Unix(tMid, 0))
	// A SignatureTimeStamp exists, but the verifier has no TSA trust anchors: the timestamp cannot be
	// validated, so the present timestamp is reported as a signature constraint failure rather than
	// silently removed from the proof set.
	v := &Verifier{Roots: roots, TSARoots: nil, Now: fixedNow(tNow)}
	rep := v.Validate(doc, sigEl, ProcessWithTime)
	if rep.Indication != Indeterminate || rep.SubIndication != SigConstraintsFailure {
		t.Fatalf("no TSA roots: got %s/%s, want INDETERMINATE/SIG_CONSTRAINTS_FAILURE", rep.Indication, rep.SubIndication)
	}
}

func TestLTVRevokedSignatureWithoutTimestampNotRecovered(t *testing.T) {
	// A revoked signature carrying no SignatureTimeStamp at all: best-signature-time is the current
	// time, so there is no proof the signing predates the revocation — stays REVOKED.
	doc, sigEl, ca, caKey, leaf := besWithCA(t)
	crl := revokingCRL(t, ca, caKey, time.Unix(tEarly, 0), time.Unix(revFuture, 0), leaf.SerialNumber)
	extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{crl}})
	tsa := newTestTSA(t)
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Now: fixedNow(tNow)}
	if rep := v.Validate(doc, sigEl, ProcessWithTime); rep.Indication != Indeterminate || rep.SubIndication != RevokedNoPOE {
		t.Fatalf("no timestamp: got %s/%s, want INDETERMINATE/REVOKED_NO_POE", rep.Indication, rep.SubIndication)
	}
}

func TestLTVFutureTimestampDoesNotRecover(t *testing.T) {
	// A SignatureTimeStamp dated AFTER current time must not raise best-signature-time above current
	// time (§5.5.4 step 3b — a token only lowers it). The certificate was revoked (tMid) before
	// current time (tNow), so the future token cannot mask the revocation: stays REVOKED.
	doc, sigEl, roots, tsaRoots := btLtRevoked(t, time.Unix(tLate, 0), time.Unix(tMid, 0))
	v := &Verifier{Roots: roots, TSARoots: tsaRoots, Now: fixedNow(tNow)}
	rep := v.Validate(doc, sigEl, ProcessWithTime)
	if rep.Indication != Indeterminate || rep.SubIndication != RevokedNoPOE {
		t.Fatalf("future timestamp: got %s/%s, want INDETERMINATE/REVOKED_NO_POE", rep.Indication, rep.SubIndication)
	}
	if !rep.BestSignatureTime.Equal(time.Unix(tNow, 0)) {
		t.Errorf("future timestamp must not lower best-signature-time below now: got %v, want %v", rep.BestSignatureTime, time.Unix(tNow, 0))
	}
}

func TestLTVPassedReportsBestSignatureTime(t *testing.T) {
	// A clean B-T signature (no revocation issue): the §5.5 process stays TOTAL-PASSED and reports
	// best-signature-time = the SignatureTimeStamp generation time (§5.5.3 output).
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	tsa := newTestTSA(t)
	tsa.now = time.Unix(tEarly, 0)
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Now: fixedNow(tNow)}
	rep := v.Validate(doc, sigEl, ProcessWithTime)
	if rep.Indication != Passed {
		t.Fatalf("clean B-T: got %s/%s, want TOTAL-PASSED (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
	if !rep.HasBestSignatureTime || !rep.BestSignatureTime.Equal(time.Unix(tEarly, 0)) {
		t.Errorf("best-signature-time: got %v (set=%v), want %v", rep.BestSignatureTime, rep.HasBestSignatureTime, time.Unix(tEarly, 0))
	}
}

func TestLTVNonRecoverableReturnedUnchanged(t *testing.T) {
	// A cryptographic failure (TOTAL-FAILED/HASH_FAILURE) is never improved by the §5.5 process.
	doc, sigEl, ca, caKey, leaf := besWithCA(t)
	crl := revokingCRL(t, ca, caKey, time.Unix(tEarly, 0), time.Unix(revFuture, 0)) // covers issuer, revokes nothing
	_ = leaf
	extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{crl}})
	// Tamper with the signed content so the reference digest no longer matches.
	doc.Root().SelectElement("content").SetText("tampered")
	v := &Verifier{Roots: rootsOf(ca), Now: fixedNow(tNow)}
	rep := v.Validate(doc, sigEl, ProcessWithTime)
	if rep.Indication != Failed || rep.SubIndication != HashFailure {
		t.Fatalf("tampered: got %s/%s, want TOTAL-FAILED/HASH_FAILURE", rep.Indication, rep.SubIndication)
	}
	if rep.HasBestSignatureTime {
		t.Errorf("a non-recoverable failure must not compute best-signature-time")
	}
}

func TestLTVRecoversRevokedIntermediateAfterTimestamp(t *testing.T) {
	// REVOKED_CA_NO_POE: an intermediate CA revoked AFTER the signature was timestamped recovers, just
	// like a revoked leaf (§5.5.4 step 4)a) checks "the returned revocation time", whichever cert it
	// belongs to). A three-certificate chain (root → intermediate → leaf) exercises the i>0 branch of
	// checkChainRevocation that a direct leaf-from-CA chain never reaches.
	root, rootKey := testCA(t)
	inter, interKey := issuedCert(t, "Intermediate", 40, true, root, rootKey, time.Time{}, time.Time{})
	leaf, leafKey := issuedCert(t, "Leaf", 41, false, inter, interKey, time.Time{}, time.Time{})
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	tsa := newTestTSA(t)
	tsa.now = time.Unix(tEarly, 0)
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	crl := revokingCRL(t, root, rootKey, time.Unix(tMid, 0), time.Unix(revFuture, 0), inter.SerialNumber)
	extendLTWith(t, doc, sigEl, &ValidationData{Certificates: []*x509.Certificate{inter}, CRLs: [][]byte{crl}})
	v := &Verifier{Roots: rootsOf(root), TSARoots: tsa.roots, Now: fixedNow(tNow)}
	if rep := v.Validate(doc, sigEl, ProcessBasic); rep.Indication != Indeterminate || rep.SubIndication != RevokedCANoPOE {
		t.Fatalf("basic: got %s/%s, want INDETERMINATE/REVOKED_CA_NO_POE (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
	if rep := v.Validate(doc, sigEl, ProcessWithTime); rep.Indication != Passed {
		t.Fatalf("LTV: got %s/%s, want TOTAL-PASSED (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

func TestLTVRecoversRevokedByOCSPAfterTimestamp(t *testing.T) {
	// The OCSP analogue of TestLTVRecoversRevokedAfterTimestamp: the leaf is revoked by an OCSP
	// response with RevokedAt AFTER best-signature-time, so it recovers (exercises the OCSP branch of
	// certRevocationStatus, structurally separate from the CRL branch).
	doc, sigEl, ca, caKey, leaf := besWithCA(t)
	tsa := newTestTSA(t)
	tsa.now = time.Unix(tEarly, 0)
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	extendLTWith(t, doc, sigEl, &ValidationData{OCSPResponses: [][]byte{revokedOCSPAt(t, ca, caKey, leaf.SerialNumber, time.Unix(tMid, 0))}})
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Now: fixedNow(tNow)}
	if rep := v.Validate(doc, sigEl, ProcessBasic); rep.Indication != Indeterminate || rep.SubIndication != RevokedNoPOE {
		t.Fatalf("basic: got %s/%s, want INDETERMINATE/REVOKED_NO_POE", rep.Indication, rep.SubIndication)
	}
	if rep := v.Validate(doc, sigEl, ProcessWithTime); rep.Indication != Passed {
		t.Fatalf("LTV: got %s/%s, want TOTAL-PASSED (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

func TestLTVRecoversSuspendedAfterTimestamp(t *testing.T) {
	// §5.5.4 step 7: a certificate suspended (certificateHold) AFTER best-signature-time recovers — the
	// suspension was not in force when the signature is proven to have existed.
	doc, sigEl, ca, caKey, leaf := besWithCA(t)
	tsa := newTestTSA(t)
	tsa.now = time.Unix(tEarly, 0)
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{holdingCRL(t, ca, caKey, time.Unix(tMid, 0), leaf.SerialNumber)}})
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Now: fixedNow(tNow)}
	if rep := v.Validate(doc, sigEl, ProcessBasic); rep.Indication != Indeterminate || rep.SubIndication != TryLater {
		t.Fatalf("basic: got %s/%s, want INDETERMINATE/TRY_LATER (suspended)", rep.Indication, rep.SubIndication)
	}
	if rep := v.Validate(doc, sigEl, ProcessWithTime); rep.Indication != Passed {
		t.Fatalf("LTV: got %s/%s, want TOTAL-PASSED (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

func TestLTVRecoversStaleThenFreshRequireRevocation(t *testing.T) {
	// §5.5.4 step 6: under RequireRevocation a CRL that is stale at current time (TRY_LATER) but fresh
	// at best-signature-time recovers — the Revocation Freshness Checker is re-run at
	// best-signature-time. Pins the revStale→revGood transition (distinct from the revoked-cert path).
	doc, sigEl, ca, caKey, _ := besWithCA(t)
	tsa := newTestTSA(t)
	tsa.now = time.Unix(tEarly, 0)
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	crl := revokingCRL(t, ca, caKey, time.Unix(tStaleThis, 0), time.Unix(tStaleNext, 0)) // covers issuer, revokes nothing
	extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{crl}})
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, RequireRevocation: true, Now: fixedNow(tNow)}
	if rep := v.Validate(doc, sigEl, ProcessBasic); rep.Indication != Indeterminate || rep.SubIndication != TryLater {
		t.Fatalf("basic: got %s/%s, want INDETERMINATE/TRY_LATER (stale)", rep.Indication, rep.SubIndication)
	}
	if rep := v.Validate(doc, sigEl, ProcessWithTime); rep.Indication != Passed {
		t.Fatalf("LTV: got %s/%s, want TOTAL-PASSED (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

func TestFreshnessNoLowerBound(t *testing.T) {
	// §5.2.5 step 2 with default maximum freshness reduces to validationTime < nextUpdate, with NO
	// lower bound: revocation data whose thisUpdate is AFTER the validation time (data issued after the
	// proven signing time, the normal B-LT case) is still fresh.
	thisUpdate := time.Unix(tMid, 0)
	nextUpdate := time.Unix(revFuture, 0)
	if !isFresh(thisUpdate, nextUpdate, time.Unix(tEarly, 0)) {
		t.Errorf("data issued at %v must be fresh at the earlier validation time %v (no lower bound)", thisUpdate, time.Unix(tEarly, 0))
	}
	// At or after nextUpdate it is not fresh.
	if isFresh(thisUpdate, nextUpdate, time.Unix(revFuture, 0)) {
		t.Errorf("data must not be fresh at/after nextUpdate")
	}
	// No nextUpdate ⇒ freshness undeterminable ⇒ not fresh.
	if isFresh(thisUpdate, time.Time{}, time.Unix(tMid, 0)) {
		t.Errorf("data without nextUpdate must not be fresh")
	}
}
