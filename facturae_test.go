package xmldsig

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/xml"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
)

// facturaeShapedSigner builds a Signer that emits the Facturae signature profile: Canonical XML 1.0
// SignedInfo, legacy V1 xades:SigningCertificate, and XAdES-EPES (an explicit SignaturePolicy, as
// Facturae mandates), under the given digest/signature algorithms.
func facturaeShapedSigner(leaf *x509.Certificate, key any, digest, sig AlgorithmID) *Signer {
	hashLen := 32
	if digest == AlgSHA1 {
		hashLen = 20
	}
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
				DigestValue: make([]byte, hashLen),
			},
		},
	}
}

func testRSA1024Leaf(t *testing.T, ca *x509.Certificate, caKey any) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(91024),
		Subject:      pkix.Name{CommonName: "Legacy Facturae 1024 Signer", Country: []string{"ES"}},
		NotBefore:    time.Unix(tEarly-3600, 0),
		NotAfter:     time.Unix(tLate, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &priv.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, priv
}

// replaceEnvelopedWithTransform mutates the URI="" reference in sigEl to use the supplied XPath or
// XPath Filter 2.0 transform element instead of AlgEnvelopedSignature, then re-digests and re-signs.
func replaceEnvelopedWithTransform(t *testing.T, s *Signer, doc *Document, sigEl *Element, txEl *etree.Element) {
	t.Helper()
	si := childElem(etreeEl(sigEl), NamespaceDS, elemSignedInfo)
	var docRef *etree.Element
	for _, r := range childElems(si, NamespaceDS, elemReference) {
		if v, ok := lookupUnprefixedAttr(r, attrURI); ok && v == "" {
			docRef = r
			break
		}
	}
	if docRef == nil {
		t.Fatal("missing URI=\"\" document reference")
	}
	txs := childElem(docRef, NamespaceDS, elemTransforms)
	for _, c := range append([]etree.Token(nil), txs.Child...) {
		txs.RemoveChild(c)
	}
	txs.AddChild(txEl)
	c14nTx := txs.CreateElement("ds:Transform")
	c14nTx.CreateAttr(attrAlgorithm, string(AlgC14N10))

	cfg, err := s.config()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg); err != nil {
		t.Fatal(err)
	}
}

// TestFacturaeProfileVerification proves the verifier accepts the Facturae signature profile
// (Canonical XML 1.0 + V1 SigningCertificate + XAdES-EPES + enveloped, including AutoFirma XPath
// and EU-DSS XPath Filter 2.0 transforms), for both modern (SHA-256) and legacy (SHA-1 / 1024-bit)
// invoices, while DefaultPolicy continues to reject un-opted-in XPath and SHA-1 algorithms.
func TestFacturaeProfileVerification(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	roots := rootsOf(ca)
	const facturaeXML = `<fe:Facturae xmlns:fe="http://www.facturae.es/Facturae/2014/v3.2.1/Facturae"><FileHeader><SchemaVersion>3.2.1</SchemaVersion></FileHeader></fe:Facturae>`

	t.Run("modern_sha256_enveloped", func(t *testing.T) {
		doc := parseDoc(t, facturaeXML)
		sigEl, err := facturaeShapedSigner(leaf, leafKey, AlgSHA256, AlgRSASHA256).SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		si := childElem(childElem(etreeEl(sigEl), NamespaceDS, elemSignedInfo), NamespaceDS, elemCanonicalizationMethod)
		if got := unprefixedAttr(si, attrAlgorithm); got != string(AlgC14N10) {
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
		if _, err := (&Verifier{Roots: roots, Now: fixedNow(tNow)}).VerifyXAdES(doc, sigEl); err != nil {
			t.Fatalf("modern Facturae without XPath under DefaultPolicy: %v", err)
		}
	})

	t.Run("autofirma_xpath_modern_sha256", func(t *testing.T) {
		doc := parseDoc(t, facturaeXML)
		s := facturaeShapedSigner(leaf, leafKey, AlgSHA256, AlgRSASHA256)
		sigEl, err := s.SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		replaceEnvelopedWithTransform(t, s, doc, sigEl, xpathTransformEl("ds", NamespaceDS, "not(ancestor-or-self::ds:Signature)"))

		if _, err := (&Verifier{Roots: roots, Now: fixedNow(tNow)}).VerifyXAdES(doc, sigEl); !errors.Is(err, ErrAlgorithmNotAllowed) {
			t.Fatalf("DefaultPolicy must reject AlgXPath: got %v, want ErrAlgorithmNotAllowed", err)
		}
		v := &Verifier{Roots: roots, Policy: FacturaePolicy(false), Now: fixedNow(tNow)}
		if _, err := v.VerifyXAdES(doc, sigEl); err != nil {
			t.Fatalf("AutoFirma XPath Facturae (SHA-256) under FacturaePolicy(false): %v", err)
		}
		if rep := v.Validate(doc, sigEl, ProcessBasic); rep.Indication != Passed || rep.XAdES == nil {
			t.Fatalf("Validate AutoFirma XPath Facturae: got %s/%s (%s)", rep.Indication, rep.SubIndication, rep.Detail)
		}
	})

	t.Run("autofirma_xpath_legacy_sha1_1024", func(t *testing.T) {
		leaf1024, key1024 := testRSA1024Leaf(t, ca, caKey)
		doc := parseDoc(t, facturaeXML)
		s := facturaeShapedSigner(leaf1024, key1024, AlgSHA1, AlgRSASHA1)
		sigEl, err := s.SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		replaceEnvelopedWithTransform(t, s, doc, sigEl, xpathTransformEl("ds", NamespaceDS, "not(ancestor-or-self::ds:Signature)"))

		if _, err := (&Verifier{Roots: roots, Policy: FacturaePolicy(false), Now: fixedNow(tNow)}).VerifyXAdES(doc, sigEl); !errors.Is(err, ErrAlgorithmNotAllowed) {
			t.Fatalf("FacturaePolicy(false) must reject SHA-1: got %v, want ErrAlgorithmNotAllowed", err)
		}
		legacy := &Verifier{Roots: roots, Policy: FacturaePolicy(true), Now: fixedNow(tNow)}
		if _, err := legacy.VerifyXAdES(doc, sigEl); err != nil {
			t.Fatalf("AutoFirma XPath Facturae (SHA-1, 1024-bit RSA) under FacturaePolicy(true): %v", err)
		}
	})

	t.Run("eudss_xpath_filter2_modern_sha256", func(t *testing.T) {
		doc := parseDoc(t, facturaeXML)
		s := facturaeShapedSigner(leaf, leafKey, AlgSHA256, AlgRSASHA256)
		sigEl, err := s.SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		replaceEnvelopedWithTransform(t, s, doc, sigEl, filter2TransformEl(string(AlgXPathFilter2), "subtract", "ds", NamespaceDS, "/descendant::ds:Signature"))

		if _, err := (&Verifier{Roots: roots, Now: fixedNow(tNow)}).VerifyXAdES(doc, sigEl); !errors.Is(err, ErrAlgorithmNotAllowed) {
			t.Fatalf("DefaultPolicy must reject AlgXPathFilter2: got %v, want ErrAlgorithmNotAllowed", err)
		}
		v := &Verifier{Roots: roots, Policy: FacturaePolicy(false), Now: fixedNow(tNow)}
		if _, err := v.VerifyXAdES(doc, sigEl); err != nil {
			t.Fatalf("EU-DSS XPathFilter2 Facturae under FacturaePolicy(false): %v", err)
		}
	})
}

type testFacturaeDoc struct {
	XMLName xml.Name `xml:"http://www.facturae.es/Facturae/2014/v3.2.2/Facturae Facturae"`
	Parties struct {
		SellerTaxID string `xml:"SellerParty>TaxIdentification>TaxIdentificationNumber"`
	} `xml:"Parties"`
	InvoiceTotal string `xml:"Invoices>Invoice>InvoiceTotals>InvoiceTotal"`
}

const sampleFacturae322 = `<fe:Facturae xmlns:fe="http://www.facturae.es/Facturae/2014/v3.2.2/Facturae">` +
	`<FileHeader><SchemaVersion>3.2.2</SchemaVersion></FileHeader>` +
	`<Parties><SellerParty><TaxIdentification><TaxIdentificationNumber>B12345678</TaxIdentificationNumber></TaxIdentification></SellerParty></Parties>` +
	`<Invoices><Invoice><InvoiceTotals><InvoiceTotal>1210.00</InvoiceTotal></InvoiceTotals></Invoice></Invoices>` +
	`</fe:Facturae>`

func extractVerifiedFacturaeBytes(t *testing.T, res *Result) []byte {
	t.Helper()
	dataRefs := res.DataReferences()
	if len(dataRefs) != 1 {
		t.Fatalf("DataReferences() len = %d, want 1", len(dataRefs))
	}
	b, err := dataRefs[0].PayloadBytes()
	if err != nil {
		t.Fatalf("PayloadBytes: %v", err)
	}
	return b
}

// TestFacturaePayloadExtraction proves that both enveloped (3-reference AutoFirma .xsig with URI="",
// #SignedProperties, and #Certificate1 ds:KeyInfo) and enveloping (<ds:Signature xmlns:fe="..."><ds:Object>)
// Facturae signatures yield namespace-complete, <ds:Signature>-free <Facturae> XML via stdlib
// encoding/xml.Unmarshal without importing beevik/etree, and fail closed when <InvoiceTotal> or
// <TaxIdentificationNumber> is tampered.
func TestFacturaePayloadExtraction(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	roots := rootsOf(ca)

	t.Run("enveloped_autofirma_three_references", func(t *testing.T) {
		build := func(t *testing.T) (*Document, *Element) {
			t.Helper()
			doc := parseDoc(t, sampleFacturae322)
			s := facturaeShapedSigner(leaf, leafKey, AlgSHA256, AlgRSASHA256)
			sigEl, err := s.SignEnveloped(doc, doc.Root())
			if err != nil {
				t.Fatal(err)
			}
			// Give ds:KeyInfo Id="Certificate1" and add the 3rd AutoFirma reference URI="#Certificate1",
			// plus versioned v1.3.2#SignedProperties Type and AutoFirma XPath on URI="".
			ki := childElem(etreeEl(sigEl), NamespaceDS, elemKeyInfo)
			ki.CreateAttr(attrID, "Certificate1")
			si := childElem(etreeEl(sigEl), NamespaceDS, elemSignedInfo)
			for _, r := range childElems(si, NamespaceDS, elemReference) {
				if unprefixedAttr(r, attrType) == XAdESSignedPropertiesType {
					r.RemoveAttr(attrType)
					r.CreateAttr(attrType, NamespaceXAdES+"SignedProperties")
				}
			}
			certRef := si.CreateElement("ds:Reference")
			certRef.CreateAttr(attrURI, "#Certificate1")
			txs := certRef.CreateElement("ds:Transforms")
			tx := txs.CreateElement("ds:Transform")
			tx.CreateAttr(attrAlgorithm, string(AlgC14N10))
			dm := certRef.CreateElement("ds:DigestMethod")
			dm.CreateAttr(attrAlgorithm, string(AlgSHA256))
			certRef.CreateElement("ds:DigestValue")

			replaceEnvelopedWithTransform(t, s, doc, sigEl, xpathTransformEl("ds", NamespaceDS, "not(ancestor-or-self::ds:Signature)"))
			return doc, sigEl
		}

		doc, sigEl := build(t)
		v := &Verifier{Roots: roots, Policy: FacturaePolicy(false), Now: fixedNow(tNow)}
		xres, err := v.VerifyXAdES(doc, sigEl)
		if err != nil {
			t.Fatalf("VerifyXAdES: %v", err)
		}
		if len(xres.References) != 3 {
			t.Fatalf("total References = %d, want 3 (URI=\"\", #SignedProperties, #Certificate1)", len(xres.References))
		}
		if len(xres.DataReferences()) != 1 {
			t.Fatalf("xres.DataReferences() len = %d, want 1", len(xres.DataReferences()))
		}
		payload := extractVerifiedFacturaeBytes(t, xres.Result)
		if bytes.Contains(payload, []byte("Signature")) {
			t.Fatalf("enveloped DigestInput still contains ds:Signature: %s", payload)
		}
		// Defensive copy check: mutating caller's slice must not affect subsequentValidate/DigestInput.
		var parsed testFacturaeDoc
		if err := xml.Unmarshal(payload, &parsed); err != nil {
			t.Fatalf("xml.Unmarshal enveloped DigestInput: %v\npayload=%s", err, payload)
		}
		if parsed.Parties.SellerTaxID != "B12345678" || parsed.InvoiceTotal != "1210.00" {
			t.Fatalf("parsed = %+v, want SellerTaxID=B12345678 InvoiceTotal=1210.00", parsed)
		}

		// Also verify via Validate with nil Roots (B2B ingestion without CA chain): Indeterminate /
		// NoCertificateChainFound, yet SigningCert and XAdES.DataReferences() are populated.
		indetVerifier := &Verifier{Policy: FacturaePolicy(false), Now: fixedNow(tNow)}
		rep := indetVerifier.Validate(doc, sigEl, ProcessBasic)
		if rep.Indication != Indeterminate || rep.SubIndication != NoCertificateChainFound {
			t.Fatalf("nil-roots Validate = %s/%s, want Indeterminate/NoCertificateChainFound", rep.Indication, rep.SubIndication)
		}
		if rep.SigningCert == nil || rep.XAdES == nil {
			t.Fatalf("nil-roots Validate must populate SigningCert and XAdES on intact signature")
		}
		if got := extractVerifiedFacturaeBytes(t, rep.XAdES.Result); !bytes.Equal(got, payload) {
			t.Fatalf("Validate DigestInput differs from VerifyXAdES DigestInput")
		}

		// Fail-closed tamper checks on both InvoiceTotal and TaxIdentificationNumber.
		for _, tc := range []struct {
			name, old, replacement string
		}{
			{"tamper_invoice_total", "1210.00", "9999.99"},
			{"tamper_tax_id", "B12345678", "B99999999"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rawDoc, _ := build(t)
				rawBytes, err := rawDoc.Bytes()
				if err != nil {
					t.Fatal(err)
				}
				tampered, err := Parse(bytes.Replace(rawBytes, []byte(tc.old), []byte(tc.replacement), 1))
				if err != nil {
					t.Fatal(err)
				}
				tamperedSig := FindSignatures(tampered.Root())[0]
				if _, err := v.VerifyXAdES(tampered, tamperedSig); !errors.Is(err, ErrDigestMismatch) {
					t.Fatalf("VerifyXAdES on %s: got %v, want ErrDigestMismatch", tc.name, err)
				}
				trep := indetVerifier.Validate(tampered, tamperedSig, ProcessBasic)
				if trep.Indication != Failed || trep.SubIndication != HashFailure || trep.XAdES != nil || trep.SigningCert != nil {
					t.Fatalf("Validate on %s: got %s/%s XAdES=%v SigningCert=%v, want Failed/HashFailure with nil XAdES & SigningCert",
						tc.name, trep.Indication, trep.SubIndication, trep.XAdES, trep.SigningCert)
				}
			})
		}
	})

	t.Run("enveloping_inherited_namespace_on_signature_root", func(t *testing.T) {
		build := func(t *testing.T) (*Document, *Element) {
			t.Helper()
			payloadDoc := parseDoc(t, sampleFacturae322)
			s := facturaeShapedSigner(leaf, leafKey, AlgSHA256, AlgRSASHA256)
			envDoc, err := s.SignEnveloping(payloadDoc.Root())
			if err != nil {
				t.Fatal(err)
			}
			// Hoist xmlns:fe onto the root <ds:Signature> and strip it from <fe:Facturae> inside
			// <ds:Object>, reproducing enveloping signers where the payload inherits xmlns:fe from
			// an ancestor outside <fe:Facturae>.
			sigRaw := etreeEl(envDoc.Root())
			sigRaw.CreateAttr("xmlns:fe", "http://www.facturae.es/Facturae/2014/v3.2.2/Facturae")
			for _, obj := range childElems(sigRaw, NamespaceDS, elemObject) {
				for _, child := range obj.ChildElements() {
					if child.Tag == "Facturae" {
						child.RemoveAttr("xmlns:fe")
					}
				}
			}
			cfg, err := s.config()
			if err != nil {
				t.Fatal(err)
			}
			if err := s.signInPlace(etreeDoc(envDoc), sigRaw, cfg); err != nil {
				t.Fatal(err)
			}
			return envDoc, envDoc.Root()
		}

		envDoc, sigEl := build(t)
		v := &Verifier{Roots: roots, Policy: FacturaePolicy(false), Now: fixedNow(tNow)}
		xres, err := v.VerifyXAdES(envDoc, sigEl)
		if err != nil {
			t.Fatalf("VerifyXAdES enveloping: %v", err)
		}
		if len(xres.DataReferences()) != 1 {
			t.Fatalf("xres.DataReferences() len = %d, want 1", len(xres.DataReferences()))
		}
		payload := extractVerifiedFacturaeBytes(t, xres.Result)
		if !strings.Contains(string(payload), `xmlns:fe="http://www.facturae.es/Facturae/2014/v3.2.2/Facturae"`) {
			t.Fatalf("CanonicalBytes did not materialize ancestor xmlns:fe onto <fe:Facturae>: %s", payload)
		}
		var parsed testFacturaeDoc
		if err := xml.Unmarshal(payload, &parsed); err != nil {
			t.Fatalf("xml.Unmarshal enveloping CanonicalBytes: %v\npayload=%s", err, payload)
		}
		if parsed.Parties.SellerTaxID != "B12345678" || parsed.InvoiceTotal != "1210.00" {
			t.Fatalf("parsed = %+v, want SellerTaxID=B12345678 InvoiceTotal=1210.00", parsed)
		}

		for _, tc := range []struct {
			name, old, replacement string
		}{
			{"tamper_invoice_total", "1210.00", "0.01"},
			{"tamper_tax_id", "B12345678", "A00000000"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rawDoc, _ := build(t)
				rawBytes, err := rawDoc.Bytes()
				if err != nil {
					t.Fatal(err)
				}
				tampered, err := Parse(bytes.Replace(rawBytes, []byte(tc.old), []byte(tc.replacement), 1))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := v.VerifyXAdES(tampered, tampered.Root()); !errors.Is(err, ErrDigestMismatch) {
					t.Fatalf("VerifyXAdES enveloping %s: got %v, want ErrDigestMismatch", tc.name, err)
				}
				trep := v.Validate(tampered, tampered.Root(), ProcessBasic)
				if trep.Indication != Failed || trep.SubIndication != HashFailure || trep.XAdES != nil {
					t.Fatalf("Validate enveloping %s: got %s/%s XAdES=%v", tc.name, trep.Indication, trep.SubIndication, trep.XAdES)
				}
			})
		}
	})
}
