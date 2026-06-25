package xmldsig

import (
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
)

// TestSignaturePolicyHashVerification covers the EPES SigPolicyHash check: with a trusted policy
// document supplied, the signature's signed SigPolicyHash must be the digest of that document. A
// matching document verifies; a different one fails closed; supplying no document keeps the prior
// identifier-only behavior; and a SHA-1 SigPolicyHash is refused under the strict default policy.
func TestSignaturePolicyHashVerification(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	roots := rootsOf(ca)
	const polID = "urn:oid:1.2.3.4.5"
	policyDoc := []byte("the signature policy document (e.g. a PDF)")

	sign := func(t *testing.T, hashMethod AlgorithmID, hashValue []byte) (*etree.Document, *etree.Element) {
		t.Helper()
		doc := parseDoc(t, `<doc><content>x</content></doc>`)
		sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{
			SigningTime:     time.Unix(tEarly, 0),
			SignaturePolicy: &SignaturePolicy{Identifier: polID, DigestMethod: hashMethod, DigestValue: hashValue},
		}}).SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		return doc, sigEl
	}

	dv, err := digest(AlgSHA256, policyDoc)
	if err != nil {
		t.Fatal(err)
	}
	doc, sigEl := sign(t, AlgSHA256, dv)

	// 1. The correct policy document: the SigPolicyHash verifies.
	v := &Verifier{Roots: roots, RequireSignaturePolicy: &SignaturePolicyRequirement{ID: polID, Document: policyDoc}, Now: fixedNow(tNow)}
	if _, err := v.VerifyXAdES(doc, sigEl); err != nil {
		t.Errorf("matching policy document: %v", err)
	}

	// 2. A different policy document: the hash must not match.
	vWrong := &Verifier{Roots: roots, RequireSignaturePolicy: &SignaturePolicyRequirement{ID: polID, Document: []byte("a different policy")}, Now: fixedNow(tNow)}
	if _, err := vWrong.VerifyXAdES(doc, sigEl); err == nil || !strings.Contains(err.Error(), "policy hash") {
		t.Errorf("mismatched policy document: got %v, want a policy-hash mismatch error", err)
	}

	// 3. No document supplied: identifier is matched, hash not checked (prior behavior preserved).
	vNoDoc := &Verifier{Roots: roots, RequireSignaturePolicy: &SignaturePolicyRequirement{ID: polID}, Now: fixedNow(tNow)}
	if _, err := vNoDoc.VerifyXAdES(doc, sigEl); err != nil {
		t.Errorf("no policy document (hash not checked): %v", err)
	}

	// 4. A SHA-1 SigPolicyHash is refused under the strict default digest allow-list.
	dv1, err := digest(AlgSHA1, policyDoc)
	if err != nil {
		t.Fatal(err)
	}
	docSHA1, sigSHA1 := sign(t, AlgSHA1, dv1)
	vSHA1 := &Verifier{Roots: roots, RequireSignaturePolicy: &SignaturePolicyRequirement{ID: polID, Document: policyDoc}, Now: fixedNow(tNow)}
	if _, err := vSHA1.VerifyXAdES(docSHA1, sigSHA1); !errors.Is(err, ErrAlgorithmNotAllowed) {
		t.Errorf("SHA-1 SigPolicyHash: got %v, want ErrAlgorithmNotAllowed", err)
	}

	// 5. A non-nil requirement with an empty ID is a configuration error, not a silent
	// match-nothing: it fails closed with a clear message rather than rejecting on a misleading
	// `policy "" not satisfied`.
	vEmpty := &Verifier{Roots: roots, RequireSignaturePolicy: &SignaturePolicyRequirement{Document: policyDoc}, Now: fixedNow(tNow)}
	if _, err := vEmpty.VerifyXAdES(doc, sigEl); err == nil || !strings.Contains(err.Error(), "RequireSignaturePolicy.ID must be set") {
		t.Errorf("empty requirement ID: got %v, want a RequireSignaturePolicy.ID config error", err)
	}
}
