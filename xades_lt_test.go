package xmldsig

import (
	"crypto/x509"
	"math/big"
	"testing"

	"github.com/beevik/etree"
)

// ltSigner produces a BES signature plus the material needed to extend it to B-LT.
func ltSigner(t *testing.T) (doc *etree.Document, sigEl *etree.Element, roots *x509.CertPool, ca *x509.Certificate, crlDER, ocspDER []byte, leaf *x509.Certificate) {
	t.Helper()
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	roots = rootsOf(ca)
	crlDER = testCRL(t, ca, caKey)
	ocspDER = testOCSP(t, ca, caKey, leaf.SerialNumber)
	doc = parseDoc(t, `<doc><content>x</content></doc>`)
	var err error
	sigEl, err = (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).
		SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	return doc, sigEl, roots, ca, crlDER, ocspDER, leaf
}

func TestXAdESExtendLTRoundTrip(t *testing.T) {
	doc, sigEl, roots, ca, crlDER, ocspDER, leaf := ltSigner(t)

	opts := ExtendOptions{ValidationData: &ValidationData{
		Certificates:  []*x509.Certificate{ca},
		CRLs:          [][]byte{crlDER},
		OCSPResponses: [][]byte{ocspDER},
	}}
	if err := Extend(doc, sigEl, LevelLT, opts); err != nil {
		t.Fatalf("extend LT: %v", err)
	}

	// Embedding unsigned values must not break core verification.
	if _, err := (&Verifier{Roots: roots}).Verify(doc, sigEl); err != nil {
		t.Fatalf("core verify after LT: %v", err)
	}

	res, err := (&Verifier{Roots: roots}).VerifyXAdES(doc, sigEl)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.EmbeddedCertificates) != 1 || !res.EmbeddedCertificates[0].Equal(ca) {
		t.Fatalf("EmbeddedCertificates = %v, want [ca]", res.EmbeddedCertificates)
	}
	if len(res.EmbeddedCRLs) != 1 || res.EmbeddedCRLs[0].Number.Cmp(big.NewInt(42)) != 0 {
		t.Fatalf("EmbeddedCRLs not round-tripped: %v", res.EmbeddedCRLs)
	}
	if len(res.EmbeddedOCSPs) != 1 || res.EmbeddedOCSPs[0].SerialNumber.Cmp(leaf.SerialNumber) != 0 {
		t.Fatalf("EmbeddedOCSPs not round-tripped: %v", res.EmbeddedOCSPs)
	}
}

func TestXAdESExtendLTRequiresData(t *testing.T) {
	doc, sigEl, _, _, _, _, _ := ltSigner(t)
	if err := Extend(doc, sigEl, LevelLT, ExtendOptions{}); err == nil {
		t.Error("LevelLT with no ValidationData should error")
	}
	if err := Extend(doc, sigEl, LevelLT, ExtendOptions{ValidationData: &ValidationData{}}); err == nil {
		t.Error("LevelLT with empty ValidationData should error")
	}
}

func TestXAdESExtendLTRejectsMalformedBuildInput(t *testing.T) {
	// INV-XADES-VALUE-WELLFORMED, build side: a non-DER CRL/OCSP must not be embedded.
	doc, sigEl, _, _, _, _, _ := ltSigner(t)
	if err := Extend(doc, sigEl, LevelLT, ExtendOptions{ValidationData: &ValidationData{CRLs: [][]byte{[]byte("not a crl")}}}); err == nil {
		t.Error("embedding a malformed CRL should error")
	}
	if err := Extend(doc, sigEl, LevelLT, ExtendOptions{ValidationData: &ValidationData{OCSPResponses: [][]byte{[]byte("not an ocsp")}}}); err == nil {
		t.Error("embedding a malformed OCSP response should error")
	}
}

func ltUSP(t *testing.T, sigEl *etree.Element) *etree.Element {
	t.Helper()
	usp := xadesChild(xadesChild(findQualifyingProperties(sigEl), "UnsignedProperties"), "UnsignedSignatureProperties")
	if usp == nil {
		t.Fatal("no UnsignedSignatureProperties")
	}
	return usp
}

func TestXAdESValueWellformedOnVerify(t *testing.T) {
	// INV-XADES-VALUE-WELLFORMED, verify side: a value element whose base64 is not a DER object of
	// its declared type is rejected.
	doc, sigEl, roots, ca, _, _, _ := ltSigner(t)
	if err := Extend(doc, sigEl, LevelLT, ExtendOptions{ValidationData: &ValidationData{Certificates: []*x509.Certificate{ca}}}); err != nil {
		t.Fatal(err)
	}
	cv := xadesChild(ltUSP(t, sigEl), "CertificateValues")
	xadesChild(cv, "EncapsulatedX509Certificate").SetText("bm90IGEgY2VydA==") // base64("not a cert")

	if _, err := (&Verifier{Roots: roots}).VerifyXAdES(doc, sigEl); err == nil {
		t.Error("a non-certificate EncapsulatedX509Certificate should be rejected")
	}
}

// zeroDigest is a syntactically valid base64 SHA-256 value (32 zero bytes) that will not equal any
// real digest — used to make a reference disagree with its embedded value.
const zeroDigest = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func TestXAdESRefValueConsistency(t *testing.T) {
	// INV-XADES-REF-VALUE-MATCH: a C reference and the embedded value that share an identity must
	// have matching digests. Build a consistent C + B-LT signature, then make each kind of
	// (timestamp-pinnable) reference digest disagree with its embedded value and confirm rejection.
	build := func() (*etree.Document, *etree.Element, *x509.CertPool) {
		doc, sigEl, roots, ca, crlDER, ocspDER, _ := ltSigner(t)
		material := func() (certs []*x509.Certificate, crls, ocsps [][]byte) {
			return []*x509.Certificate{ca}, [][]byte{crlDER}, [][]byte{ocspDER}
		}
		c, cr, o := material()
		if err := Extend(doc, sigEl, LevelC, ExtendOptions{CompleteRefs: &CompleteRefs{Certificates: c, CRLs: cr, OCSPResponses: o}}); err != nil {
			t.Fatal(err)
		}
		if err := Extend(doc, sigEl, LevelLT, ExtendOptions{ValidationData: &ValidationData{Certificates: c, CRLs: cr, OCSPResponses: o}}); err != nil {
			t.Fatal(err)
		}
		return doc, sigEl, roots
	}

	doc, sigEl, roots := build()
	if _, err := (&Verifier{Roots: roots}).VerifyXAdES(doc, sigEl); err != nil {
		t.Fatalf("consistent refs+values should verify: %v", err)
	}

	// digestValueUnder returns the ds:DigestValue under a named digest child (CertDigest or
	// DigestAlgAndValue) of the located reference.
	cases := []struct {
		name   string
		locate func(usp *etree.Element) *etree.Element // returns the digest holder (CertDigest/DigestAlgAndValue)
	}{
		{"cert", func(usp *etree.Element) *etree.Element {
			cert := xadesChild(xadesChild(xadesChild(usp, "CompleteCertificateRefs"), "CertRefs"), "Cert")
			return xadesChild(cert, "CertDigest")
		}},
		{"crl", func(usp *etree.Element) *etree.Element {
			ref := xadesChild(xadesChild(xadesChild(usp, "CompleteRevocationRefs"), "CRLRefs"), "CRLRef")
			return xadesChild(ref, "DigestAlgAndValue")
		}},
		{"ocsp", func(usp *etree.Element) *etree.Element {
			ref := xadesChild(xadesChild(xadesChild(usp, "CompleteRevocationRefs"), "OCSPRefs"), "OCSPRef")
			return xadesChild(ref, "DigestAlgAndValue")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc, sigEl, roots := build()
			holder := tc.locate(ltUSP(t, sigEl))
			dv := childElem(holder, NamespaceDS, elemDigestValue)
			if dv == nil {
				t.Fatalf("%s: no DigestValue to corrupt", tc.name)
			}
			dv.SetText(zeroDigest)
			if _, err := (&Verifier{Roots: roots}).VerifyXAdES(doc, sigEl); err == nil {
				t.Errorf("a %s reference digest that disagrees with its embedded value should be rejected", tc.name)
			}
		})
	}
}
