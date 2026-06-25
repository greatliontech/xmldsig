package xmldsig

import (
	"crypto/x509"
	"testing"
	"time"
)

// facturaeShapedSigner builds a Signer that emits the Facturae signature profile: Canonical XML 1.0
// SignedInfo, legacy V1 xades:SigningCertificate, and XAdES-EPES (an explicit SignaturePolicy, as
// Facturae mandates), under the given digest/signature algorithms.
func facturaeShapedSigner(leaf *x509.Certificate, key any, digest, sig AlgorithmID) *Signer {
	return &Signer{
		Key:              key,
		Certs:            []*x509.Certificate{leaf},
		Canonicalization: AlgC14N10,
		DigestMethod:     digest,
		SignatureMethod:  sig,
		XAdES: &XAdESProperties{
			SigningTime:          time.Unix(tEarly, 0),
			SigningCertificateV1: true, // Facturae uses the legacy V1 SigningCertificate
			SignaturePolicy: &SignaturePolicy{
				Identifier:   "http://www.facturae.es/politica_de_firma_formato_facturae/politica_de_firma_formato_facturae_v3_1.pdf",
				DigestMethod: digest,
				// A placeholder SigPolicyHash: it is signed content; the verifier checks it against a real
				// policy document only when Verifier.RequireSignaturePolicy is set (not exercised here).
				DigestValue: make([]byte, 20),
			},
		},
	}
}

// TestFacturaeProfileVerification proves the verifier accepts the Facturae signature profile
// (Canonical XML 1.0 + V1 SigningCertificate + XAdES-EPES + enveloped), for both modern (SHA-256)
// and legacy (SHA-1) invoices, and that the legacy SHA-1 form is gated by FacturaePolicy's opt-in.
// This locks in real-world Facturae verification (separately confirmed against a genuine .xsig).
func TestFacturaeProfileVerification(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	roots := rootsOf(ca)
	const facturaeXML = `<fe:Facturae xmlns:fe="http://www.facturae.es/Facturae/2009/v3.2/Facturae"><FileHeader><SchemaVersion>3.2</SchemaVersion></FileHeader></fe:Facturae>`

	// Modern Facturae (SHA-256) verifies under the strict default policy unchanged.
	t.Run("modern_sha256", func(t *testing.T) {
		doc := parseDoc(t, facturaeXML)
		sigEl, err := facturaeShapedSigner(leaf, leafKey, AlgSHA256, AlgRSASHA256).SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		// Confirm the Facturae shape was emitted: C14N 1.0 SignedInfo + V1 SigningCertificate + EPES.
		si := childElem(childElem(etreeEl(sigEl), NamespaceDS, elemSignedInfo), NamespaceDS, elemCanonicalizationMethod)
		if got := si.SelectAttrValue(attrAlgorithm, ""); got != string(AlgC14N10) {
			t.Errorf("SignedInfo c14n = %q, want Canonical XML 1.0", got)
		}
		qp := findQualifyingProperties(etreeEl(sigEl))
		ssp := xadesChild(xadesChild(qp, "SignedProperties"), "SignedSignatureProperties")
		if xadesChild(ssp, "SigningCertificate") == nil {
			t.Error("expected legacy V1 xades:SigningCertificate")
		}
		if xadesChild(ssp, "SignaturePolicyIdentifier") == nil {
			t.Error("expected XAdES-EPES SignaturePolicyIdentifier")
		}
		v := &Verifier{Roots: roots, Policy: FacturaePolicy(false), Now: fixedNow(tNow)}
		if _, err := v.VerifyXAdES(doc, sigEl); err != nil {
			t.Fatalf("modern Facturae verify: %v", err)
		}
		// FacturaePolicy(false) is exactly DefaultPolicy, so the bare default verifier also accepts it.
		if _, err := (&Verifier{Roots: roots, Now: fixedNow(tNow)}).VerifyXAdES(doc, sigEl); err != nil {
			t.Fatalf("modern Facturae under DefaultPolicy: %v", err)
		}
	})

	// Legacy Facturae (SHA-1 throughout) is accepted only with the SHA-1 opt-in; the strict default
	// rejects it (algorithm not allowed).
	t.Run("legacy_sha1", func(t *testing.T) {
		doc := parseDoc(t, facturaeXML)
		sigEl, err := facturaeShapedSigner(leaf, leafKey, AlgSHA1, AlgRSASHA1).SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := (&Verifier{Roots: roots, Now: fixedNow(tNow)}).VerifyXAdES(doc, sigEl); err == nil {
			t.Error("strict default policy must reject a SHA-1 Facturae signature")
		}
		legacy := &Verifier{Roots: roots, Policy: FacturaePolicy(true), Now: fixedNow(tNow)}
		if _, err := legacy.VerifyXAdES(doc, sigEl); err != nil {
			t.Fatalf("legacy Facturae verify under FacturaePolicy(true): %v", err)
		}
	})
}
