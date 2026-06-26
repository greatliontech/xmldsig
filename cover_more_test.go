package xmldsig

import (
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

// TestSigningCertDigestMethodAbsent covers signingCertDigestMethod's no-CertDigest path: a signature
// without a SigningCertificate property (here a plain non-XAdES signature) reports (",", false), so
// the §5.5/§5.6 crypto-constraints re-check has no CertDigest method to police.
func TestSigningCertDigestMethodAbsent(t *testing.T) {
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	kp := rsaKey(t)
	sigEl, err := (&Signer{Key: kp.priv}).SignEnveloped(doc, doc.Root()) // plain XML-DSig: no XAdES props
	if err != nil {
		t.Fatal(err)
	}
	if m, ok := signingCertDigestMethod(etreeEl(sigEl)); ok || m != "" {
		t.Errorf("no SigningCertificate: got (%q, %v), want (\"\", false)", m, ok)
	}
}

// TestVerifySignaturePolicyHashTransformsHint covers the verifySignaturePolicyHash branch that, when
// the SigPolicyHash declares ds:Transforms and the supplied (untransformed) octets do not match,
// hints that the caller must supply the transformed policy octets.
func TestVerifySignaturePolicyHashTransformsHint(t *testing.T) {
	p := &ParsedSignaturePolicy{
		DigestMethod: AlgSHA256,
		DigestValue:  make([]byte, 32), // a SHA-256-length hash that won't match "policy doc"
		Transforms:   []Transform{{Algorithm: AlgExcC14N}},
	}
	err := verifySignaturePolicyHash(p, []byte("policy doc"), DefaultPolicy())
	if err == nil || !strings.Contains(err.Error(), "ds:Transforms") {
		t.Errorf("transforms mismatch: got %v, want the transformed-octets hint", err)
	}
	// Control: the same mismatch WITHOUT declared Transforms omits the hint.
	p.Transforms = nil
	if err := verifySignaturePolicyHash(p, []byte("policy doc"), DefaultPolicy()); err == nil || strings.Contains(err.Error(), "ds:Transforms") {
		t.Errorf("no-transforms mismatch: got %v, want a plain hash-mismatch error", err)
	}
}

// TestRevocationDelegatedResponderRevokedByOCSP covers delegatedResponderRevocationStatus's OCSP
// branch (the CRL branch is covered by TestRevocationDelegatedResponderMustNotBeRevoked): a delegated
// OCSP responder whose own certificate is revoked — by an OCSP response from the issuer this time —
// must be ignored, so its "good" for the leaf cannot mask the leaf's CRL revocation (no false-PASS).
func TestRevocationDelegatedResponderRevokedByOCSP(t *testing.T) {
	doc, sigEl, ca, caKey, leaf := besWithCA(t)
	responder, responderKey := ocspResponder(t, ca, caKey, true)
	leafRevoked := revokingCRL(t, ca, caKey, time.Unix(revPast, 0), time.Unix(revFuture, 0), leaf.SerialNumber)
	responderRevoked := revokedOCSP(t, ca, caKey, responder.SerialNumber) // issuer (ca) revokes the responder via OCSP
	leafGood := signedOCSPAt(t, ca, responder, responderKey, leaf.SerialNumber, ocsp.Good, time.Unix(tNow, 0))
	extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{leafRevoked}, OCSPResponses: [][]byte{responderRevoked, leafGood}})
	if rep := (&Verifier{Roots: rootsOf(ca), Now: fixedNow(tNow)}).Validate(doc, sigEl, ProcessBasic); rep.SubIndication != RevokedNoPOE {
		t.Fatalf("OCSP-revoked delegated responder must be ignored so the leaf's CRL revocation wins; got %s/%s", rep.Indication, rep.SubIndication)
	}
}
