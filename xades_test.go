package xmldsig

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"testing"
	"time"

	"github.com/beevik/etree"
)

// testLeafKeySerial issues a leaf certificate for a specific key and serial under ca — used to
// produce two distinct certificates that certify the SAME public key.
func testLeafKeySerial(t *testing.T, ca *x509.Certificate, caKey, key *rsa.PrivateKey, serial int64) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "signer"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(1<<31, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func rootsOf(certs ...*x509.Certificate) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	return pool
}

func TestXAdESBESRoundTrip(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	roots := rootsOf(ca)
	signTime := time.Date(2026, 6, 22, 12, 30, 0, 0, time.UTC)

	newSigner := func() *Signer {
		return &Signer{
			Key:   leafKey,
			Certs: []*x509.Certificate{leaf},
			XAdES: &XAdESProperties{SigningTime: signTime},
		}
	}

	t.Run("enveloped", func(t *testing.T) {
		doc := parseDoc(t, `<doc><content>xades enveloped</content></doc>`)
		sigEl, err := newSigner().SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		res, err := (&Verifier{Roots: roots}).VerifyXAdES(doc, sigEl)
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		if !res.HasSigningTime || !res.SigningTime.Equal(signTime) {
			t.Errorf("SigningTime = %v (has=%v), want %v", res.SigningTime, res.HasSigningTime, signTime)
		}
	})

	t.Run("detached", func(t *testing.T) {
		doc := parseDoc(t, `<root><data Id="d1">payload</data></root>`)
		sigEl, err := newSigner().SignDetached(doc, RefSpec{URI: "#d1"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := (&Verifier{Roots: roots}).VerifyXAdES(doc, sigEl); err != nil {
			t.Fatalf("verify: %v", err)
		}
	})

	t.Run("enveloping", func(t *testing.T) {
		data := etree.NewElement("payload")
		data.SetText("enveloped data")
		doc, err := newSigner().SignEnveloping(FromEtreeElement(data))
		if err != nil {
			t.Fatal(err)
		}
		sigEl := doc.Root()
		if _, err := (&Verifier{Roots: roots}).VerifyXAdES(doc, sigEl); err != nil {
			t.Fatalf("verify: %v", err)
		}
	})
}

func TestXAdESSigningTimeOptional(t *testing.T) {
	// SigningTime is optional; its absence must verify cleanly with HasSigningTime false.
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).
		SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	res, err := (&Verifier{Roots: rootsOf(ca)}).VerifyXAdES(doc, sigEl)
	if err != nil {
		t.Fatal(err)
	}
	if res.HasSigningTime {
		t.Error("HasSigningTime is true though no SigningTime was emitted")
	}
}

func TestXAdESDoesNotMutateRequest(t *testing.T) {
	// The XAdES augmentation must not mutate the caller's Request (it stays reusable).
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	signer := &Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	req := &Request{
		References: []RefSpec{{URI: "", Transforms: []TransformSpec{{Algorithm: AlgEnvelopedSignature}, {Algorithm: AlgExcC14N}}}},
		Parent:     doc.Root(),
	}
	if _, err := signer.Sign(doc, req); err != nil {
		t.Fatal(err)
	}
	if len(req.References) != 1 || req.Id != "" || len(req.Objects) != 0 {
		t.Errorf("Sign mutated the caller's Request: refs=%d id=%q objs=%d, want 1/\"\"/0",
			len(req.References), req.Id, len(req.Objects))
	}
}

func TestXAdESRequiresCertificate(t *testing.T) {
	kp := rsaKey(t)
	doc := parseDoc(t, `<doc>x</doc>`)
	if _, err := (&Signer{Key: kp.priv, XAdES: &XAdESProperties{}}).SignEnveloped(doc, doc.Root()); err == nil {
		t.Error("XAdES signing without a certificate should error")
	}
}

func TestXAdESPlainSignatureIsNotXAdES(t *testing.T) {
	// A plain XML-DSig signature has no QualifyingProperties: VerifyXAdES must reject it as
	// non-XAdES even though core verification passes.
	kp := rsaKey(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, _ := (&Signer{Key: kp.priv}).SignEnveloped(doc, doc.Root())
	v := pinnedKey(kp.pub)
	if _, err := v.Verify(doc, sigEl); err != nil {
		t.Fatalf("core verify should pass: %v", err)
	}
	if _, err := v.VerifyXAdES(doc, sigEl); err == nil {
		t.Error("VerifyXAdES accepted a non-XAdES signature")
	}
}

func TestXAdESSignedPropertiesMustBeCovered(t *testing.T) {
	// INV-XADES-SIGNEDPROPS-COVERED: SignedProperties present and digest-valid, but covered by a
	// reference WITHOUT the SignedProperties Type. Core verification passes; VerifyXAdES must
	// reject because nothing binds SignedProperties as the signed XAdES properties.
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	roots := rootsOf(ca)

	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	// Build a COMPLETE, valid QualifyingProperties (with a real SigningCertificate over leaf), so
	// the only defect is the covering reference's missing Type — isolating the coverage check.
	cfg := config{certs: []*x509.Certificate{leaf}, digestMethod: AlgSHA256, xades: &XAdESProperties{}}
	qp, err := buildQualifyingProperties(cfg, "sig1", "sp1")
	if err != nil {
		t.Fatal(err)
	}
	obj := etree.NewElement("ds:Object")
	obj.AddChild(qp)

	req := &Request{
		Id: "sig1",
		References: []RefSpec{
			{URI: "", Transforms: []TransformSpec{{Algorithm: AlgEnvelopedSignature}, {Algorithm: AlgExcC14N}}},
			// SignedProperties reference WITHOUT the SignedProperties Type — the only defect.
			{URI: "#sp1", Transforms: []TransformSpec{{Algorithm: AlgExcC14N}}},
		},
		Objects: []*Element{FromEtreeElement(obj)},
		Parent:  doc.Root(),
	}
	signer := &Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}} // plain signer, no XAdES augmentation
	sigEl, err := signer.Sign(doc, req)
	if err != nil {
		t.Fatal(err)
	}
	v := &Verifier{Roots: roots}
	if _, err := v.Verify(doc, sigEl); err != nil {
		t.Fatalf("core verify should pass: %v", err)
	}
	if _, err := v.VerifyXAdES(doc, sigEl); err == nil {
		t.Error("VerifyXAdES accepted a signature whose SignedProperties is not covered by a typed reference")
	}
}

func TestXAdESTypedReferenceMustResolveToSignedProperties(t *testing.T) {
	// INV-XADES-SIGNEDPROPS-COVERED (identity half): a typed reference that resolves to a DECOY
	// element rather than the real SignedProperties must not count as coverage. The real
	// SignedProperties (with SigningCertificate) is present but unsigned; an attacker provides a
	// decoy covered by a Type=SignedProperties reference. VerifyXAdES must reject.
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	roots := rootsOf(ca)

	doc := parseDoc(t, `<doc><content>x</content><decoy Id="decoy">d</decoy></doc>`)
	cfg := config{certs: []*x509.Certificate{leaf}, digestMethod: AlgSHA256, xades: &XAdESProperties{}}
	qp, err := buildQualifyingProperties(cfg, "sig1", "realsp") // real, complete, but unreferenced
	if err != nil {
		t.Fatal(err)
	}
	obj := etree.NewElement("ds:Object")
	obj.AddChild(qp)
	req := &Request{
		Id: "sig1",
		References: []RefSpec{
			{URI: "", Transforms: []TransformSpec{{Algorithm: AlgEnvelopedSignature}, {Algorithm: AlgExcC14N}}},
			// A Type=SignedProperties reference that resolves to the DECOY, not realsp.
			{URI: "#decoy", Type: XAdESSignedPropertiesType, Transforms: []TransformSpec{{Algorithm: AlgExcC14N}}},
		},
		Objects: []*Element{FromEtreeElement(obj)},
		Parent:  doc.Root(),
	}
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}}).Sign(doc, req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&Verifier{Roots: roots}).Verify(doc, sigEl); err != nil {
		t.Fatalf("core verify should pass: %v", err)
	}
	if _, err := (&Verifier{Roots: roots}).VerifyXAdES(doc, sigEl); err == nil {
		t.Error("VerifyXAdES accepted a typed reference resolving to a decoy, not SignedProperties")
	}
}

func TestXAdESSigningCertBindingDetectsCertSwap(t *testing.T) {
	// INV-XADES-SIGNINGCERT-BINDING: swap the KeyInfo certificate for a DIFFERENT certificate
	// that certifies the SAME key. Core verification still passes (same key), but the signed
	// SigningCertificate digests the original certificate, so the binding must reject.
	ca, caKey := testCA(t)
	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certA := testLeafKeySerial(t, ca, caKey, leafKey, 100)
	certA2 := testLeafKeySerial(t, ca, caKey, leafKey, 101) // same key, different certificate
	roots := rootsOf(ca)

	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	signer := &Signer{Key: leafKey, Certs: []*x509.Certificate{certA}, XAdES: &XAdESProperties{}}
	sigEl, err := signer.SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&Verifier{Roots: roots}).VerifyXAdES(doc, sigEl); err != nil {
		t.Fatalf("sanity verify failed: %v", err)
	}

	// Swap the KeyInfo certificate to the same-key sibling.
	ki := childElem(etreeEl(sigEl), NamespaceDS, elemKeyInfo)
	xc := childElem(childElem(ki, NamespaceDS, "X509Data"), NamespaceDS, "X509Certificate")
	xc.SetText(base64.StdEncoding.EncodeToString(certA2.Raw))

	// Core verification still passes (the key is unchanged)...
	if _, err := (&Verifier{Roots: roots}).Verify(doc, sigEl); err != nil {
		t.Fatalf("core verify should still pass after same-key cert swap: %v", err)
	}
	// ...but the XAdES binding must catch the certificate substitution.
	if _, err := (&Verifier{Roots: roots}).VerifyXAdES(doc, sigEl); err == nil {
		t.Error("SigningCertificate binding did not detect a same-key certificate swap")
	}
}

func TestXAdESTargetMustMatchSignature(t *testing.T) {
	// QualifyingProperties/@Target is unsigned; tampering it must be rejected.
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	roots := rootsOf(ca)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).
		SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	qp := findQualifyingProperties(etreeEl(sigEl))
	qp.CreateAttr("Target", "#somethingElse")
	if _, err := (&Verifier{Roots: roots}).VerifyXAdES(doc, sigEl); err == nil {
		t.Error("VerifyXAdES accepted a QualifyingProperties with a mismatched Target")
	}
}

func TestXAdESSigningCertificateV1(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	roots := rootsOf(ca)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	signer := &Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{SigningCertificateV1: true}}
	sigEl, err := signer.SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	// V1 form emits xades:SigningCertificate with IssuerSerial.
	qp := findQualifyingProperties(etreeEl(sigEl))
	ssp := xadesChild(xadesChild(qp, "SignedProperties"), "SignedSignatureProperties")
	if xadesChild(ssp, "SigningCertificate") == nil {
		t.Error("V1 mode did not emit xades:SigningCertificate")
	}
	if _, err := (&Verifier{Roots: roots}).VerifyXAdES(doc, sigEl); err != nil {
		t.Errorf("verify V1: %v", err)
	}
}

func TestEssIssuerSerialDER(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, _ := testLeaf(t, ca, caKey)
	der, err := essIssuerSerialDER(leaf)
	if err != nil {
		t.Fatal(err)
	}
	var is struct {
		Issuer       asn1.RawValue
		SerialNumber *big.Int
	}
	rest, err := asn1.Unmarshal(der, &is)
	if err != nil || len(rest) != 0 {
		t.Fatalf("IssuerSerial not well-formed DER: err=%v rest=%d", err, len(rest))
	}
	if is.SerialNumber.Cmp(leaf.SerialNumber) != 0 {
		t.Errorf("serial = %v, want %v", is.SerialNumber, leaf.SerialNumber)
	}
	// Issuer is GeneralNames (SEQUENCE OF GeneralName); the single GeneralName is a [4]
	// directoryName whose content is the issuer's DER-encoded Name.
	var gn asn1.RawValue
	if _, err := asn1.Unmarshal(is.Issuer.Bytes, &gn); err != nil {
		t.Fatal(err)
	}
	if gn.Class != asn1.ClassContextSpecific || gn.Tag != 4 {
		t.Errorf("GeneralName tag = (class %d, tag %d), want directoryName [4]", gn.Class, gn.Tag)
	}
	if !bytes.Equal(gn.Bytes, leaf.RawIssuer) {
		t.Error("directoryName does not equal the certificate's RawIssuer")
	}
}
