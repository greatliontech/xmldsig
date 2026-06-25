package xmldsig

import (
	"crypto/rsa"
	"crypto/x509"
	"testing"
	"time"

	"github.com/beevik/etree"
)

const (
	sunset2021 = 1609459200 // 2021-01-01 — after the gSts (2020) signature timestamp
	sunset2019 = 1546300800 // 2019-01-01 — before it
)

// signValidBES signs a BES signature with a non-expired certificate, returning the document,
// signature element, and CA.
func signValidBES(t *testing.T) (*etree.Document, *etree.Element, *x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	return doc, sigEl, ca, caKey
}

func sunsetPolicy(alg AlgorithmID, sunset int64) Policy {
	p := DefaultPolicy()
	p.AlgorithmExpiry = map[AlgorithmID]time.Time{alg: time.Unix(sunset, 0)}
	return p
}

func TestCryptoConstraintsSunsetBasicFailure(t *testing.T) {
	// §5.2.8: an allow-listed signature algorithm used at/after its reliability sunset is
	// INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE_NO_POE in the Basic process; with no sunset it passes.
	doc, sigEl, ca, _ := signValidBES(t)
	v := &Verifier{Roots: rootsOf(ca), Policy: sunsetPolicy(AlgRSASHA256, sunset2021), Now: fixedNow(tNow)}
	if rep := v.ValidateSignature(doc, sigEl); rep.Indication != Indeterminate || rep.SubIndication != CryptoConstraintsFailureNoPOE {
		t.Fatalf("got %s/%s, want INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE_NO_POE (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
	v2 := &Verifier{Roots: rootsOf(ca), Now: fixedNow(tNow)} // default policy: no sunset
	if rep := v2.ValidateSignature(doc, sigEl); rep.Indication != Passed {
		t.Fatalf("without a sunset: got %s/%s, want PASSED", rep.Indication, rep.SubIndication)
	}
}

func TestCryptoConstraintsSunsetLTVRecovers(t *testing.T) {
	// §5.5.4 step 4)c: a signature timestamp proving the signature existed before the sunset recovers
	// the crypto-constraints failure to PASSED.
	doc, sigEl, ca, _ := signValidBES(t)
	tsa := newTestTSA(t)
	tsa.now = time.Unix(gSts, 0) // 2020, before the 2021 sunset
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Policy: sunsetPolicy(AlgRSASHA256, sunset2021), Now: fixedNow(tNow)}
	if rep := v.ValidateSignature(doc, sigEl); rep.SubIndication != CryptoConstraintsFailureNoPOE {
		t.Fatalf("basic: got %s/%s, want CRYPTO_CONSTRAINTS_FAILURE_NO_POE", rep.Indication, rep.SubIndication)
	}
	if rep := v.ValidateSignatureLTV(doc, sigEl); rep.Indication != Passed {
		t.Fatalf("LTV: got %s/%s, want TOTAL-PASSED (best-sig-time 2020 < sunset 2021; detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

func TestCryptoConstraintsSunsetLTVNoRecoveryWhenSunsetTooEarly(t *testing.T) {
	// Sunset BEFORE the signature timestamp: the algorithm was already unreliable when the signature
	// was made, so §5.5 cannot recover.
	doc, sigEl, ca, _ := signValidBES(t)
	tsa := newTestTSA(t)
	tsa.now = time.Unix(gSts, 0) // 2020, AFTER the 2019 sunset
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Policy: sunsetPolicy(AlgRSASHA256, sunset2019), Now: fixedNow(tNow)}
	if rep := v.ValidateSignatureLTV(doc, sigEl); rep.Indication != Indeterminate || rep.SubIndication != CryptoConstraintsFailureNoPOE {
		t.Fatalf("LTV: got %s/%s, want INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE_NO_POE", rep.Indication, rep.SubIndication)
	}
}

func TestCryptoConstraintsSunsetLTARecoversViaArchivePOE(t *testing.T) {
	// §5.6.2.4 step 4: with no signature timestamp, best-signature-time is current time (after the
	// sunset) so §5.5 cannot recover; the archive timestamp's POE (2020, before the sunset) lets §5.6
	// recover to PASSED.
	doc, sigEl, ca, _ := signValidBES(t)
	tsa := newTestTSA(t)
	tsa.now = time.Unix(gSts, 0) // archive timestamp at 2020
	if err := Extend(doc, sigEl, LevelLTA, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Policy: sunsetPolicy(AlgRSASHA256, sunset2021), Now: fixedNow(tNow)}
	if rep := v.ValidateSignatureLTV(doc, sigEl); rep.SubIndication != CryptoConstraintsFailureNoPOE {
		t.Fatalf("LTV: got %s/%s, want CRYPTO_CONSTRAINTS_FAILURE_NO_POE (best-sig-time = now)", rep.Indication, rep.SubIndication)
	}
	if rep := v.ValidateSignatureLTA(doc, sigEl); rep.Indication != Passed {
		t.Fatalf("LTA: got %s/%s, want TOTAL-PASSED (archive POE 2020 < sunset 2021; detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

func TestCryptoConstraintsOffAllowlistNeverRecovers(t *testing.T) {
	// An off-allow-list algorithm was never reliable, so it is NON-recoverable by construction: it is
	// classified as SIG_CONSTRAINTS_FAILURE (not the recoverable CRYPTO_CONSTRAINTS_FAILURE_NO_POE), so
	// neither §5.5 nor §5.6 even considers it for recovery — even with a valid pre-everything signature
	// timestamp. Guards the false-PASS surface structurally: the recovery's guard never matches.
	doc, sigEl, ca, _ := signValidBES(t)
	tsa := newTestTSA(t)
	tsa.now = time.Unix(gSts, 0)
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	policy := DefaultPolicy()
	delete(policy.Signature, AlgRSASHA256) // remove the signature algorithm from the allow-list
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Policy: policy, Now: fixedNow(tNow)}
	if rep := v.ValidateSignature(doc, sigEl); rep.Indication != Indeterminate || rep.SubIndication != SigConstraintsFailure {
		t.Fatalf("basic: got %s/%s, want INDETERMINATE/SIG_CONSTRAINTS_FAILURE (off-allow-list is non-recoverable)", rep.Indication, rep.SubIndication)
	}
	if rep := v.ValidateSignatureLTV(doc, sigEl); rep.Indication != Indeterminate || rep.SubIndication != SigConstraintsFailure {
		t.Fatalf("LTV: got %s/%s, want INDETERMINATE/SIG_CONSTRAINTS_FAILURE (off-allow-list must not recover)", rep.Indication, rep.SubIndication)
	}
}

func TestCryptoConstraintsDigestSunsetLTVRecovers(t *testing.T) {
	// The sunset applies to a reference DigestMethod (SHA-256), exercising the si.References loop and
	// the digest-POE reasoning: a signature-value POE before the sunset recovers it (the digest is part
	// of the signed SignedInfo).
	doc, sigEl, ca, _ := signValidBES(t)
	tsa := newTestTSA(t)
	tsa.now = time.Unix(gSts, 0)
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Policy: sunsetPolicy(AlgSHA256, sunset2021), Now: fixedNow(tNow)}
	if rep := v.ValidateSignature(doc, sigEl); rep.SubIndication != CryptoConstraintsFailureNoPOE {
		t.Fatalf("basic: got %s/%s, want CRYPTO_CONSTRAINTS_FAILURE_NO_POE (digest sunset)", rep.Indication, rep.SubIndication)
	}
	if rep := v.ValidateSignatureLTV(doc, sigEl); rep.Indication != Passed {
		t.Fatalf("LTV: got %s/%s, want TOTAL-PASSED (digest reliable at best-sig-time)", rep.Indication, rep.SubIndication)
	}
}

func TestBaselineSAVEnforcedOnRecovery(t *testing.T) {
	// A configured baseline constraint must hold even when §5.5 recovers the signature. The Basic
	// process skips the baseline check once crypto sets INDETERMINATE, so the recovery has to re-apply
	// it — otherwise a recovered signature reaches PASSED while skipping the required structure.
	doc, sigEl, ca, _ := signValidBES(t)
	tsa := newTestTSA(t)
	tsa.now = time.Unix(gSts, 0)
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil { // B-T, but NOT B-LTA
		t.Fatal(err)
	}
	blta := BaselineBLTA
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Policy: sunsetPolicy(AlgRSASHA256, sunset2021), RequireBaseline: &blta, Now: fixedNow(tNow)}
	if rep := v.ValidateSignatureLTV(doc, sigEl); rep.Indication != Indeterminate || rep.SubIndication != SigConstraintsFailure {
		t.Fatalf("LTV: got %s/%s, want INDETERMINATE/SIG_CONSTRAINTS_FAILURE (a recovered signature must still meet the configured baseline)", rep.Indication, rep.SubIndication)
	}
}
