package xmldsig

import (
	"bytes"
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
)

// verifySig is a self-contained check that a freshly produced signature is internally
// consistent and cryptographically valid: every reference digest recomputes to its stored
// DigestValue, and the SignatureValue verifies over the canonicalized SignedInfo. It is the
// core of what chunk 8 will do (minus trust/allowlist policy).
func verifySig(t *testing.T, wdoc *Document, wsigEl *Element, pub crypto.PublicKey) {
	t.Helper()
	doc, sigEl := etreeDoc(wdoc), etreeEl(wsigEl)
	sig, err := parseSignature(sigEl)
	if err != nil {
		t.Fatalf("parse produced signature: %v", err)
	}
	for _, ref := range sig.SignedInfo.References {
		input, err := referenceDigestInput(ref, doc, nil)
		if err != nil {
			t.Fatalf("reference %q digest input: %v", ref.URI, err)
		}
		sum, err := digest(ref.DigestMethod, input)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(sum, ref.DigestValue) {
			t.Fatalf("reference %q digest mismatch", ref.URI)
		}
	}
	si := sig.SignedInfo
	c14n, err := canonicalizeNodeSet(&nodeSet{doc: doc, apex: si.el}, si.CanonicalizationMethod, si.C14NInclusivePrefixes)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyValue(si.SignatureMethod, pub, c14n, sig.SignatureValue); err != nil {
		t.Fatalf("SignatureValue did not verify: %v", err)
	}
}

func parseDoc(t *testing.T, src string) *Document {
	t.Helper()
	d, err := ParseString(src)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestSignEnvelopedAllAlgorithms(t *testing.T) {
	cases := []struct {
		name string
		key  func(*testing.T) keyPair
	}{
		{"RSA", rsaKey},
		{"ECDSA-P256", func(t *testing.T) keyPair { return ecdsaKey(t, elliptic.P256()) }},
		{"ECDSA-P384", func(t *testing.T) keyPair { return ecdsaKey(t, elliptic.P384()) }},
		{"ECDSA-P521", func(t *testing.T) keyPair { return ecdsaKey(t, elliptic.P521()) }},
		{"Ed25519", ed25519Key},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kp := tc.key(t)
			doc := parseDoc(t, `<doc><content>hello world</content></doc>`)
			signer := &Signer{Key: kp.priv}
			sigEl, err := signer.SignEnveloped(doc, doc.Root())
			if err != nil {
				t.Fatal(err)
			}
			// The signature is a child of the signed element.
			if etreeEl(sigEl).Parent() != etreeEl(doc.Root()) {
				t.Error("enveloped signature is not a child of the target")
			}
			verifySig(t, doc, sigEl, kp.pub)
		})
	}
}

func TestSignEnvelopedDefaultsAreExclusiveAndSHA256(t *testing.T) {
	kp := rsaKey(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: kp.priv}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := ParseSignature(sigEl)
	if sig.SignedInfo.CanonicalizationMethod != AlgExcC14N {
		t.Errorf("default c14n = %q, want exclusive", sig.SignedInfo.CanonicalizationMethod)
	}
	if sig.SignedInfo.SignatureMethod != AlgRSASHA256 {
		t.Errorf("default sig method = %q, want rsa-sha256", sig.SignedInfo.SignatureMethod)
	}
	if r := sig.SignedInfo.References[0]; r.DigestMethod != AlgSHA256 {
		t.Errorf("default digest = %q, want sha256", r.DigestMethod)
	}
}

func TestSignEnvelopedTamperDetected(t *testing.T) {
	kp := rsaKey(t)
	doc := parseDoc(t, `<doc><content>original</content></doc>`)
	sigEl, err := (&Signer{Key: kp.priv}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	// Tamper with the signed content; the data-reference digest must no longer match.
	doc.Root().Etree().FindElement("content").SetText("tampered")
	sig, _ := ParseSignature(sigEl)
	ref := sig.SignedInfo.References[0]
	input, _ := referenceDigestInput(ref, etreeDoc(doc), nil)
	sum, _ := digest(ref.DigestMethod, input)
	if bytes.Equal(sum, ref.DigestValue) {
		t.Error("digest still matched after tampering with signed content")
	}
}

func TestSignEnvelopedTargetById(t *testing.T) {
	kp := ecdsaKey(t, elliptic.P256())
	doc := parseDoc(t, `<root><item Id="it1"><v>1</v></item><other>x</other></root>`)
	target := wrapEl(doc.Root().Etree().FindElement("item"))
	sigEl, err := (&Signer{Key: kp.priv}).SignEnveloped(doc, target)
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := ParseSignature(sigEl)
	if r := sig.SignedInfo.References[0]; r.URI != "#it1" {
		t.Errorf("reference URI = %q, want #it1", r.URI)
	}
	verifySig(t, doc, sigEl, kp.pub)
}

func TestSignDetached(t *testing.T) {
	kp := rsaKey(t)
	doc := parseDoc(t, `<root><data Id="d1">payload</data><meta Id="m1">info</meta></root>`)
	sigEl, err := (&Signer{Key: kp.priv}).SignDetached(doc,
		RefSpec{URI: "#d1"}, RefSpec{URI: "#m1"})
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := ParseSignature(sigEl)
	if len(sig.SignedInfo.References) != 2 {
		t.Fatalf("references = %d, want 2", len(sig.SignedInfo.References))
	}
	verifySig(t, doc, sigEl, kp.pub)
}

func TestSignEnveloping(t *testing.T) {
	kp := ed25519Key(t)
	data := etree.NewElement("payload")
	data.SetText("enveloped data")
	doc, err := (&Signer{Key: kp.priv}).SignEnveloping(FromEtreeElement(data))
	if err != nil {
		t.Fatal(err)
	}
	// The Signature is the root and contains the Object with the data.
	sigEl := doc.Root()
	if obj := sigEl.Etree().FindElement("Object/payload"); obj == nil || obj.Text() != "enveloped data" {
		t.Error("enveloping Object does not contain the data")
	}
	verifySig(t, doc, sigEl, kp.pub)
}

func selfSignedCert(t *testing.T) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(12345),
		Subject:      pkix.Name{CommonName: "xmldsig test"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(1<<31, 0),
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

func TestSignWithKeyInfoCertificate(t *testing.T) {
	cert, key := selfSignedCert(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: key, Certs: []*x509.Certificate{cert}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := ParseSignature(sigEl)
	if sig.KeyInfo == nil {
		t.Fatal("KeyInfo not included when Certs given")
	}
	xc := sig.KeyInfo.el.FindElement("X509Data/X509Certificate")
	if xc == nil {
		t.Fatal("X509Certificate element missing")
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(xc.Text()), ""))
	if err != nil || !bytes.Equal(decoded, cert.Raw) {
		t.Errorf("KeyInfo cert does not match the signer's certificate")
	}
	verifySig(t, doc, sigEl, &key.PublicKey)
}

func TestSignNoKeyErrors(t *testing.T) {
	doc := parseDoc(t, `<doc/>`)
	if _, err := (&Signer{}).SignEnveloped(doc, doc.Root()); err == nil {
		t.Error("signing without a key should error")
	}
}

func TestSignCertKeyMismatchErrors(t *testing.T) {
	certA, _ := selfSignedCert(t) // certA certifies keyA
	_, keyB := selfSignedCert(t)  // an unrelated key
	doc := parseDoc(t, `<doc/>`)
	_, err := (&Signer{Key: keyB, Certs: []*x509.Certificate{certA}}).SignEnveloped(doc, doc.Root())
	if err == nil {
		t.Error("signing with a certificate that does not match the key should error")
	}
}

func TestSignIncompatibleMethodErrors(t *testing.T) {
	kp := ed25519Key(t)
	doc := parseDoc(t, `<doc/>`)
	signer := &Signer{Key: kp.priv, SignatureMethod: AlgRSASHA256} // RSA method, Ed25519 key
	if _, err := signer.SignEnveloped(doc, doc.Root()); err == nil {
		t.Error("expected error signing with a method incompatible with the key")
	}
}

func TestSignEnvelopedInclusiveC14N(t *testing.T) {
	// SignedInfo canonicalized with inclusive C14N 1.1 must still round-trip: the fragment
	// apex renders the in-scope ds (and any inherited) namespaces.
	kp := rsaKey(t)
	doc := parseDoc(t, `<doc xmlns:p="urn:p"><p:content>x</p:content></doc>`)
	sigEl, err := (&Signer{Key: kp.priv, Canonicalization: AlgC14N11}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	verifySig(t, doc, sigEl, kp.pub)
}

func TestSignGeneralMultipleReferences(t *testing.T) {
	// The general Sign with two references using different transforms and digest methods.
	kp := rsaKey(t)
	doc := parseDoc(t, `<root><a Id="a1">A</a><b Id="b1">B</b></root>`)
	sigEl, err := (&Signer{Key: kp.priv}).Sign(doc, &Request{
		References: []RefSpec{
			{URI: "#a1", Transforms: []TransformSpec{{Algorithm: AlgExcC14N}}},
			{URI: "#b1", Transforms: []TransformSpec{{Algorithm: AlgC14N11}}, DigestMethod: AlgSHA512},
		},
		Parent: doc.Root(),
	})
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := ParseSignature(sigEl)
	if len(sig.SignedInfo.References) != 2 {
		t.Fatalf("references = %d, want 2", len(sig.SignedInfo.References))
	}
	if sig.SignedInfo.References[1].DigestMethod != AlgSHA512 {
		t.Errorf("second reference digest = %q, want sha512", sig.SignedInfo.References[1].DigestMethod)
	}
	verifySig(t, doc, sigEl, kp.pub)
}
