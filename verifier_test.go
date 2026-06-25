package xmldsig

import (
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

// TestVerifyEnforcesAllowlistPerAlgorithmClass guards that checkAlgorithms — via the shared
// signedInfoAlgorithms enumeration — rejects a forbidden algorithm in EACH class with an OTHERWISE
// VALID signature (so the rejection is the allow-list, not a crypto failure). This keeps the
// enumeration mutation-safe: dropping a class would let one of these through, and because the
// §5.5/§5.6 recovery re-check iterates the same enumeration, the gate and the recovery can never
// diverge. (The signature method and the c14n-transform classes are covered elsewhere; this adds the
// SignedInfo CanonicalizationMethod and the reference DigestMethod.)
func TestVerifyEnforcesAllowlistPerAlgorithmClass(t *testing.T) {
	kp := rsaKey(t)
	sign := func(t *testing.T, c14n, digest AlgorithmID) (*Document, *Element) {
		t.Helper()
		doc := parseDoc(t, `<doc><content>x</content></doc>`)
		sigEl, err := (&Signer{Key: kp.priv, Canonicalization: c14n}).Sign(doc, &Request{
			Parent: doc.Root(),
			References: []RefSpec{{
				URI:          "",
				Transforms:   []TransformSpec{{Algorithm: AlgEnvelopedSignature}, {Algorithm: AlgExcC14N}},
				DigestMethod: digest,
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return doc, sigEl
	}
	cases := []struct {
		name         string
		c14n, digest AlgorithmID
		policy       func() Policy
	}{
		{
			name: "signedinfo_canonicalization", c14n: AlgC14N10, digest: AlgSHA256,
			policy: func() Policy { p := DefaultPolicy(); delete(p.Canonicalization, AlgC14N10); return p },
		},
		{
			name: "reference_digest", c14n: AlgExcC14N, digest: AlgSHA512,
			policy: func() Policy { p := DefaultPolicy(); delete(p.Digest, AlgSHA512); return p },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc, sigEl := sign(t, tc.c14n, tc.digest)
			_, err := (&Verifier{Policy: tc.policy(), KeyFunc: pinnedKey(kp.pub).KeyFunc}).Verify(doc, sigEl)
			if !errors.Is(err, ErrAlgorithmNotAllowed) {
				t.Fatalf("forbidden %s with a valid signature: got %v, want ErrAlgorithmNotAllowed", tc.name, err)
			}
		})
	}
}

// pinnedKey returns a Verifier that trusts exactly the given public key (bypassing chain
// validation), the simplest trust binding for round-trip tests.
func pinnedKey(pub crypto.PublicKey) *Verifier {
	return &Verifier{KeyFunc: func(*KeyInfo, AlgorithmID) (crypto.PublicKey, error) { return pub, nil }}
}

func TestVerifyRoundTripAllAlgorithms(t *testing.T) {
	cases := []struct {
		name string
		key  func(*testing.T) keyPair
	}{
		{"RSA", rsaKey},
		{"ECDSA-P256", func(t *testing.T) keyPair { return ecdsaKey(t, elliptic.P256()) }},
		{"ECDSA-P384", func(t *testing.T) keyPair { return ecdsaKey(t, elliptic.P384()) }},
		{"Ed25519", ed25519Key},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kp := tc.key(t)
			doc := parseDoc(t, `<doc><content>verify me</content></doc>`)
			sigEl, err := (&Signer{Key: kp.priv}).SignEnveloped(doc, doc.Root())
			if err != nil {
				t.Fatal(err)
			}
			res, err := pinnedKey(kp.pub).Verify(doc, sigEl)
			if err != nil {
				t.Fatalf("verify: %v", err)
			}
			if len(res.References) != 1 {
				t.Errorf("validated references = %d, want 1", len(res.References))
			}
		})
	}
}

func TestVerifyTamperedContentFails(t *testing.T) {
	kp := rsaKey(t)
	doc := parseDoc(t, `<doc><content>original</content></doc>`)
	sigEl, _ := (&Signer{Key: kp.priv}).SignEnveloped(doc, doc.Root())
	doc.Root().Etree().FindElement("content").SetText("tampered")
	if _, err := pinnedKey(kp.pub).Verify(doc, sigEl); err == nil {
		t.Error("verification accepted tampered content")
	}
}

func TestVerifyWrongKeyFails(t *testing.T) {
	kp := rsaKey(t)
	other := rsaKey(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, _ := (&Signer{Key: kp.priv}).SignEnveloped(doc, doc.Root())
	if _, err := pinnedKey(other.pub).Verify(doc, sigEl); err == nil {
		t.Error("verification accepted a signature under the wrong key")
	}
}

func TestVerifyRejectsDisallowedDigest(t *testing.T) {
	// SHA-1 digest with an ALLOWED (RSA-SHA256) signature method, so only the digest
	// allow-list can reject it — isolating that check.
	kp := rsaKey(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: kp.priv, DigestMethod: AlgSHA1, SignatureMethod: AlgRSASHA256}).
		SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pinnedKey(kp.pub).Verify(doc, sigEl); err == nil {
		t.Error("default policy accepted a SHA-1 digest")
	}
	p := DefaultPolicy()
	p.Digest[AlgSHA1] = true
	if _, err := (&Verifier{Policy: p, KeyFunc: pinnedKey(kp.pub).KeyFunc}).Verify(doc, sigEl); err != nil {
		t.Errorf("explicitly-allowed SHA-1 digest failed: %v", err)
	}
}

func TestVerifyRejectsDisallowedSignatureMethod(t *testing.T) {
	// SHA-256 digest (allowed) with an RSA-SHA1 signature method (disallowed), isolating the
	// signature-method allow-list.
	kp := rsaKey(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: kp.priv, DigestMethod: AlgSHA256, SignatureMethod: AlgRSASHA1}).
		SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pinnedKey(kp.pub).Verify(doc, sigEl); err == nil {
		t.Error("default policy accepted an RSA-SHA1 signature method")
	}
}

func TestVerifyRejectsDisallowedCanonicalizationTransform(t *testing.T) {
	kp := rsaKey(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: kp.priv, Canonicalization: AlgExcC14N}).Sign(doc, &Request{
		Parent: doc.Root(),
		References: []RefSpec{{
			URI:          "",
			Transforms:   []TransformSpec{{Algorithm: AlgEnvelopedSignature}, {Algorithm: AlgC14N10}},
			DigestMethod: AlgSHA256,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	policy := DefaultPolicy()
	policy.Canonicalization = map[AlgorithmID]bool{AlgExcC14N: true}
	if _, err := (&Verifier{Policy: policy, KeyFunc: pinnedKey(kp.pub).KeyFunc}).Verify(doc, sigEl); err == nil {
		t.Fatal("verification accepted a reference c14n transform outside Policy.Canonicalization")
	}
}

// --- certificate-chain trust ---

func testCA(t *testing.T) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Unix(0, 0),
		NotAfter:              time.Unix(1<<31, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	return cert, key
}

func testLeafKU(t *testing.T, ca *x509.Certificate, caKey *rsa.PrivateKey, ku x509.KeyUsage) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "signer"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(1<<31, 0),
		KeyUsage:     ku,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	cert, _ := x509.ParseCertificate(der)
	return cert, key
}

func testLeaf(t *testing.T, ca *x509.Certificate, caKey *rsa.PrivateKey) (*x509.Certificate, *rsa.PrivateKey) {
	return testLeafKU(t, ca, caKey, x509.KeyUsageDigitalSignature)
}

func TestVerifyCertificateChain(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)

	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf, ca}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(ca)
	res, err := (&Verifier{Roots: roots}).Verify(doc, sigEl)
	if err != nil {
		t.Fatalf("trusted chain failed: %v", err)
	}
	if res.SigningCert == nil || res.SigningCert.Subject.CommonName != "signer" {
		t.Errorf("SigningCert = %v", res.SigningCert)
	}
}

func TestVerifyUntrustedCertificateRejected(t *testing.T) {
	// INV-KEYINFO-UNTRUSTED: a certificate in KeyInfo is not trusted without a matching root.
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, _ := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf, ca}}).SignEnveloped(doc, doc.Root())

	// No roots configured: must fail with the explicit "no trust roots" error, NOT fall back
	// to the system root pool (which would trust any publicly-CA-issued certificate).
	_, err := (&Verifier{}).Verify(doc, sigEl)
	if err == nil || !strings.Contains(err.Error(), "no trust roots") {
		t.Errorf("no-roots verify: err=%v, want an explicit no-trust-roots error (never system roots)", err)
	}
	// A different, unrelated root: chain does not build.
	otherCA, _ := testCA(t)
	roots := x509.NewCertPool()
	roots.AddCert(otherCA)
	if _, err := (&Verifier{Roots: roots}).Verify(doc, sigEl); err == nil {
		t.Error("verification trusted a certificate under an unrelated root")
	}
}

func TestVerifyExpiredCertificateRejected(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc>x</doc>`)
	sigEl, _ := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf, ca}}).SignEnveloped(doc, doc.Root())
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	// Validate at a time after the certificate's NotAfter.
	v := &Verifier{Roots: roots, Now: func() time.Time { return time.Unix(1<<32, 0) }}
	if _, err := v.Verify(doc, sigEl); err == nil {
		t.Error("verification accepted an expired certificate")
	}
}

func TestVerifyDuplicateIDRejected(t *testing.T) {
	// Signature wrapping: a same-document reference whose id resolves to two elements fails.
	kp := rsaKey(t)
	doc := parseDoc(t, `<root><data Id="d1">real</data></root>`)
	sigEl, _ := (&Signer{Key: kp.priv}).SignDetached(doc, RefSpec{URI: "#d1"})
	// Inject a second element with the same Id (the wrapping attack).
	evil := doc.Root().Etree().CreateElement("data")
	evil.CreateAttr("Id", "d1")
	evil.SetText("injected")
	if _, err := pinnedKey(kp.pub).Verify(doc, sigEl); err == nil {
		t.Error("verification accepted a document with a duplicate signed Id")
	}
}

func TestVerifyValidatedReferenceIdentity(t *testing.T) {
	// The result reports the exact element that was digested, so the caller acts on it.
	kp := rsaKey(t)
	doc := parseDoc(t, `<root><data Id="d1">payload</data></root>`)
	sigEl, _ := (&Signer{Key: kp.priv}).SignDetached(doc, RefSpec{URI: "#d1"})
	res, err := pinnedKey(kp.pub).Verify(doc, sigEl)
	if err != nil {
		t.Fatal(err)
	}
	if el := res.References[0].Element; el == nil || el.Tag() != "data" || el.Text() != "payload" {
		t.Errorf("validated element = %v, want the <data> element", el)
	}
}

func TestVerifyValidatedReferenceWholeDocNil(t *testing.T) {
	// The ValidatedReference.Element contract: a whole-document reference (URI="") resolves to no
	// single node, so its Element is nil. A non-nil wrapper around a nil etree node would mislead a
	// caller that checks Element != nil, so wrapEl(nil) must stay nil.
	kp := rsaKey(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, _ := (&Signer{Key: kp.priv}).SignEnveloped(doc, doc.Root())
	res, err := pinnedKey(kp.pub).Verify(doc, sigEl)
	if err != nil {
		t.Fatal(err)
	}
	if got := res.References[0].Reference.URI; got != "" {
		t.Fatalf("expected the whole-document reference (URI=%q), got %q", "", got)
	}
	if res.References[0].Element != nil {
		t.Errorf("whole-document reference Element = %v, want nil", res.References[0].Element)
	}
}

func TestVerifyRequireKeyInfo(t *testing.T) {
	kp := rsaKey(t)
	doc := parseDoc(t, `<doc>x</doc>`)
	sigEl, _ := (&Signer{Key: kp.priv}).SignEnveloped(doc, doc.Root()) // no certs => no KeyInfo
	p := DefaultPolicy()
	p.RequireKeyInfo = true
	v := &Verifier{Policy: p, KeyFunc: func(*KeyInfo, AlgorithmID) (crypto.PublicKey, error) { return kp.pub, nil }}
	if _, err := v.Verify(doc, sigEl); err == nil {
		t.Error("policy required KeyInfo but verification passed without it")
	}
}

func TestVerifyCustomIDAttrWrappingRejected(t *testing.T) {
	// H1 regression: with a custom ID attribute registered, the digest-resolution path and the
	// duplicate-ID check must use the SAME attribute set. An attacker injecting an element with
	// the same id under a DIFFERENT recognized attribute creates a duplicate that must be
	// rejected (not silently validated against only the default-Id element).
	kp := rsaKey(t)
	doc := parseDoc(t, `<root><signed Id="d1">SIGNED</signed></root>`)
	sigEl, err := (&Signer{Key: kp.priv}).SignDetached(doc, RefSpec{URI: "#d1"})
	if err != nil {
		t.Fatal(err)
	}
	evil := doc.Root().Etree().CreateElement("evil")
	evil.CreateAttr("ID", "d1") // same id, but under the "ID" attribute the verifier also honors
	evil.SetText("ATTACKER")
	v := &Verifier{
		IDAttributes: []IDAttr{{Space: "", Key: "ID"}},
		KeyFunc:      func(*KeyInfo, AlgorithmID) (crypto.PublicKey, error) { return kp.pub, nil },
	}
	if _, err := v.Verify(doc, sigEl); err == nil {
		t.Error("custom IDAttributes allowed a duplicate-id wrapping attack")
	}
}

func TestVerifyRejectsCertWithoutSigningKeyUsage(t *testing.T) {
	// M1 regression: a trusted, correctly-chained leaf whose KeyUsage forbids signing must be
	// rejected (Go's x509.Verify does not check basic KeyUsage).
	ca, caKey := testCA(t)
	leaf, leafKey := testLeafKU(t, ca, caKey, x509.KeyUsageKeyEncipherment)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, _ := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf, ca}}).SignEnveloped(doc, doc.Root())
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := (&Verifier{Roots: roots}).Verify(doc, sigEl); err == nil {
		t.Error("accepted a certificate whose key usage does not permit signing")
	}
}

func TestVerifyDocumentFindsSignature(t *testing.T) {
	kp := rsaKey(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	if _, err := (&Signer{Key: kp.priv}).SignEnveloped(doc, doc.Root()); err != nil {
		t.Fatal(err)
	}
	if _, err := pinnedKey(kp.pub).VerifyDocument(doc); err != nil {
		t.Errorf("VerifyDocument: %v", err)
	}
	if sigs := FindSignatures(doc.Root()); len(sigs) != 1 {
		t.Errorf("FindSignatures = %d, want 1", len(sigs))
	}
}

func TestPolicyMergeFillsNilListsIndependently(t *testing.T) {
	// Each allow-list defaults INDEPENDENTLY: a caller who sets a custom Signature list (e.g. to allow an
	// extra algorithm) keeps it verbatim while the nil sibling lists are still filled from the strict
	// default — the merge is per-field, not all-or-nothing.
	custom := map[AlgorithmID]bool{AlgRSASHA256: true, AlgRSASHA512: true}
	p := (&Verifier{Policy: Policy{Signature: custom}}).policy()
	if len(p.Signature) != 2 || !p.Signature[AlgRSASHA512] {
		t.Errorf("custom Signature allow-list must be kept verbatim, got %v", p.Signature)
	}
	if !p.Digest[AlgSHA256] || !p.Canonicalization[AlgExcC14N] || len(p.Transform) == 0 {
		t.Error("nil sibling lists (Digest/Canonicalization/Transform) must be filled from the strict default")
	}
	// Symmetrically: a custom Digest list set, Signature nil → Signature filled, Digest kept.
	q := (&Verifier{Policy: Policy{Digest: map[AlgorithmID]bool{AlgSHA512: true}}}).policy()
	if len(q.Digest) != 1 || !q.Digest[AlgSHA512] || !q.Signature[AlgRSASHA256] {
		t.Errorf("custom Digest kept + nil Signature filled expected, got Digest=%v Signature set=%v", q.Digest, q.Signature[AlgRSASHA256])
	}
}

func TestPolicyPartialMergePreservesFields(t *testing.T) {
	// A partial Policy (only ValidationModel/TimeStampDelay set, allow-lists nil) must KEEP those fields
	// AND inherit the strict default allow-lists + minimum key strength — not be silently replaced by
	// DefaultPolicy wholesale (the former footgun).
	p := (&Verifier{Policy: Policy{ValidationModel: ChainModel, TimeStampDelay: time.Hour}}).policy()
	if p.ValidationModel != ChainModel {
		t.Errorf("ValidationModel = %d, want ChainModel (must not be dropped)", p.ValidationModel)
	}
	if p.TimeStampDelay != time.Hour {
		t.Errorf("TimeStampDelay = %v, want 1h (must not be dropped)", p.TimeStampDelay)
	}
	if !p.Signature[AlgRSASHA256] || !p.Digest[AlgSHA256] || !p.Canonicalization[AlgExcC14N] {
		t.Error("a partial Policy must inherit the strict default allow-lists")
	}
	if p.MinRSABits != 2048 {
		t.Errorf("MinRSABits = %d, want the default 2048 (0 = unset)", p.MinRSABits)
	}
	// A negative MinRSABits is preserved (explicit "no minimum").
	if got := (&Verifier{Policy: Policy{MinRSABits: -1}}).policy().MinRSABits; got != -1 {
		t.Errorf("MinRSABits = %d, want -1 preserved (explicit no-minimum)", got)
	}
	// A non-nil empty allow-list is "deny all" and is kept, not defaulted.
	if got := (&Verifier{Policy: Policy{Signature: map[AlgorithmID]bool{}}}).policy().Signature; len(got) != 0 {
		t.Errorf("explicit empty Signature allow-list must be kept (deny all), got %d entries", len(got))
	}
	// A zero Policy still yields the full strict default.
	if (&Verifier{}).policy().MinRSABits != 2048 {
		t.Error("zero Policy must yield DefaultPolicy")
	}
}

// caWithValidity builds a self-signed CA certificate with an explicit validity window (for chain-model
// non-overlapping-validity tests).
func caWithValidity(t *testing.T, cn string, serial int64, nb, na time.Time) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: nb, NotAfter: na,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		IsCA:     true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// ncIntermediate builds a CA certificate carrying a (critical) nameConstraints extension, signed by
// parent (for the chain-model fail-safe test).
func ncIntermediate(t *testing.T, parent *x509.Certificate, parentKey *rsa.PrivateKey, serial int64, nb, na time.Time) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "NC Inter"},
		NotBefore: nb, NotAfter: na,
		KeyUsage: x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
		PermittedDNSDomains: []string{"example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// pathLen0CA builds a CA certificate with pathLenConstraint = 0 (may issue only end-entity certs),
// signed by parent (for the chain-model pathLen test).
func pathLen0CA(t *testing.T, parent *x509.Certificate, parentKey *rsa.PrivateKey, serial int64, nb, na time.Time) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "PathLen0 CA"},
		NotBefore: nb, NotAfter: na,
		KeyUsage: x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
		MaxPathLen: 0, MaxPathLenZero: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// policyConstraintCA builds a CA certificate carrying a critical policyConstraints extension
// (requireExplicitPolicy SkipCerts=0), signed by parent (for the chain-model policy fail-safe test). Go
// parses this extension, so it does NOT land in UnhandledCriticalExtensions — only the OID scan rejects it.
func policyConstraintCA(t *testing.T, parent *x509.Certificate, parentKey *rsa.PrivateKey, serial int64, nb, na time.Time) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	// policyConstraints ::= SEQUENCE { requireExplicitPolicy [0] SkipCerts OPTIONAL }; SkipCerts = 0.
	pcValue, err := asn1.Marshal(struct {
		RequireExplicit int `asn1:"optional,tag:0"`
	}{RequireExplicit: 0})
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "PolicyConstraint CA"},
		NotBefore: nb, NotAfter: na,
		KeyUsage: x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 36}, Critical: true, Value: pcValue}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// rootWithNameConstraints builds a self-signed trust root carrying a (vacuously-satisfiable) name
// constraint, for the chain-model root-constraint fail-safe test.
func rootWithNameConstraints(t *testing.T, serial int64, nb, na time.Time) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "NC Root"},
		NotBefore: nb, NotAfter: na,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, IsCA: true, BasicConstraintsValid: true,
		PermittedDNSDomains: []string{"example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// crossSignedPair builds two CA certificates that each name the other as issuer (a cross-signing cycle):
// a.Issuer == b.Subject (a signed by b's key) and b.Issuer == a.Subject (b signed by a's key). Returns a
// and a's key (used to sign a leaf below a). For the chain-model termination test.
func crossSignedPair(t *testing.T) (a, b *x509.Certificate, aKey *rsa.PrivateKey) {
	t.Helper()
	ak, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	bk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(cn string, serial int64) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Unix(1200000000, 0), NotAfter: time.Unix(1<<31, 0),
			KeyUsage: x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
		}
	}
	aName, bName := mk("Cycle A", 40), mk("Cycle B", 41)                              // templates supplying the issuer Subject
	aDER, err := x509.CreateCertificate(rand.Reader, aName, bName, &ak.PublicKey, bk) // a: subject A, issuer B, signed by bk
	if err != nil {
		t.Fatal(err)
	}
	bDER, err := x509.CreateCertificate(rand.Reader, bName, aName, &bk.PublicKey, ak) // b: subject B, issuer A, signed by ak
	if err != nil {
		t.Fatal(err)
	}
	if a, err = x509.ParseCertificate(aDER); err != nil {
		t.Fatal(err)
	}
	if b, err = x509.ParseCertificate(bDER); err != nil {
		t.Fatal(err)
	}
	return a, b, ak
}
