package xmldsig

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/beevik/etree"
	"golang.org/x/crypto/ocsp"
)

func testCRL(t *testing.T, ca *x509.Certificate, caKey *rsa.PrivateKey) []byte {
	t.Helper()
	tmpl := &x509.RevocationList{
		Number:     big.NewInt(42),
		ThisUpdate: time.Unix(1600000000, 0),
		NextUpdate: time.Unix(1700000000, 0),
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, ca, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func testOCSP(t *testing.T, ca *x509.Certificate, caKey *rsa.PrivateKey, serial *big.Int) []byte {
	t.Helper()
	tmpl := ocsp.Response{
		Status:       ocsp.Good,
		SerialNumber: serial,
		ThisUpdate:   time.Unix(1600000000, 0),
		ProducedAt:   time.Unix(1600000000, 0),
	}
	der, err := ocsp.CreateResponse(ca, ca, tmpl, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestXAdESExtendCRoundTrip(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	roots := rootsOf(ca)
	crlDER := testCRL(t, ca, caKey)
	ocspDER := testOCSP(t, ca, caKey, leaf.SerialNumber)

	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).
		SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	opts := ExtendOptions{CompleteRefs: &CompleteRefs{
		Certificates:  []*x509.Certificate{ca},
		CRLs:          [][]byte{crlDER},
		OCSPResponses: [][]byte{ocspDER},
	}}
	if err := Extend(doc, sigEl, LevelC, opts); err != nil {
		t.Fatalf("extend C: %v", err)
	}

	// Adding unsigned C references must not break core verification.
	if _, err := (&Verifier{Roots: roots}).Verify(doc, sigEl); err != nil {
		t.Fatalf("core verify after C: %v", err)
	}

	res, err := (&Verifier{Roots: roots}).VerifyXAdES(doc, sigEl)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.CertificateRefs) != 1 {
		t.Fatalf("CertificateRefs = %d, want 1", len(res.CertificateRefs))
	}
	if len(res.RevocationRefs) != 2 {
		t.Fatalf("RevocationRefs = %d, want 2 (CRL + OCSP)", len(res.RevocationRefs))
	}

	// Construction correctness: each ref's digest equals the digest of the referenced DER.
	wantCert, _ := digest(AlgSHA256, ca.Raw)
	if !bytes.Equal(res.CertificateRefs[0].DigestValue, wantCert) {
		t.Error("CompleteCertificateRefs digest does not match the CA certificate")
	}
	for _, r := range res.RevocationRefs {
		var input []byte
		switch r.Kind {
		case "CRL":
			input = crlDER
		case "OCSP":
			input = ocspDER
		default:
			t.Fatalf("unexpected revocation ref kind %q", r.Kind)
		}
		want, _ := digest(r.DigestMethod, input)
		if !bytes.Equal(r.DigestValue, want) {
			t.Errorf("%s ref digest does not match the referenced DER", r.Kind)
		}
	}
}

func TestXAdESCRefIdentifiers(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	crlDER := testCRL(t, ca, caKey)
	ocspDER := testOCSP(t, ca, caKey, leaf.SerialNumber)

	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, _ := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).
		SignEnveloped(doc, doc.Root())
	opts := ExtendOptions{CompleteRefs: &CompleteRefs{CRLs: [][]byte{crlDER}, OCSPResponses: [][]byte{ocspDER}}}
	if err := Extend(doc, sigEl, LevelC, opts); err != nil {
		t.Fatal(err)
	}
	usp := xadesChild(xadesChild(findQualifyingProperties(sigEl), "UnsignedProperties"), "UnsignedSignatureProperties")
	crr := xadesChild(usp, "CompleteRevocationRefs")

	crlID := xadesChild(xadesChild(xadesChild(crr, "CRLRefs"), "CRLRef"), "CRLIdentifier")
	if crlID == nil || xadesChild(crlID, "Number").Text() != "42" {
		t.Errorf("CRLIdentifier/Number not built: %v", crlID)
	}
	ocspID := xadesChild(xadesChild(xadesChild(crr, "OCSPRefs"), "OCSPRef"), "OCSPIdentifier")
	if ocspID == nil || xadesChild(ocspID, "ProducedAt") == nil || xadesChild(ocspID, "ResponderID") == nil {
		t.Error("OCSPIdentifier (ResponderID/ProducedAt) not built")
	}
}

func TestParseCompleteRefsMalformed(t *testing.T) {
	// parseCompleteRefs must never panic. Cert/CRLRef digests are required; OCSPRef
	// DigestAlgAndValue is optional (schema-valid without it).
	mk := func(inner string) *etree.Element {
		doc := parseDoc(t, `<xades:UnsignedSignatureProperties xmlns:xades="`+NamespaceXAdES+
			`" xmlns:ds="`+NamespaceDS+`">`+inner+`</xades:UnsignedSignatureProperties>`)
		return doc.Root()
	}
	t.Run("Cert without CertDigest errors", func(t *testing.T) {
		_, _, err := parseCompleteRefs(mk(`<xades:CompleteCertificateRefs><xades:CertRefs><xades:Cert/></xades:CertRefs></xades:CompleteCertificateRefs>`))
		if err == nil {
			t.Error("expected an error for Cert without CertDigest")
		}
	})
	t.Run("CRLRef without DigestAlgAndValue errors", func(t *testing.T) {
		_, _, err := parseCompleteRefs(mk(`<xades:CompleteRevocationRefs><xades:CRLRefs><xades:CRLRef/></xades:CRLRefs></xades:CompleteRevocationRefs>`))
		if err == nil {
			t.Error("expected an error for CRLRef without DigestAlgAndValue")
		}
	})
	t.Run("OCSPRef without DigestAlgAndValue is allowed", func(t *testing.T) {
		_, revRefs, err := parseCompleteRefs(mk(`<xades:CompleteRevocationRefs><xades:OCSPRefs><xades:OCSPRef><xades:OCSPIdentifier><xades:ProducedAt>2020-01-01T00:00:00Z</xades:ProducedAt></xades:OCSPIdentifier></xades:OCSPRef></xades:OCSPRefs></xades:CompleteRevocationRefs>`))
		if err != nil {
			t.Fatalf("OCSPRef without DigestAlgAndValue should be allowed: %v", err)
		}
		if len(revRefs) != 1 || revRefs[0].DigestValue != nil {
			t.Errorf("want one OCSP ref with nil digest, got %+v", revRefs)
		}
	})
}

func TestXAdESExtendCRequiresRefs(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, _ := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).
		SignEnveloped(doc, doc.Root())
	if err := Extend(doc, sigEl, LevelC, ExtendOptions{}); err == nil {
		t.Error("LevelC without CompleteRefs should error")
	}
	if err := Extend(doc, sigEl, LevelC, ExtendOptions{CompleteRefs: &CompleteRefs{}}); err == nil {
		t.Error("LevelC with empty CompleteRefs should error")
	}
}
