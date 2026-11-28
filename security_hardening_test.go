package xmldsig

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/greatliontech/xmldsig/internal/c14n"
)

func testThreeTierPKI(t *testing.T, leafNotAfter time.Time) (rootCA, interCA, leaf *x509.Certificate, leafKey *rsa.PrivateKey) {
	t.Helper()
	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1001),
		Subject:               pkix.Name{CommonName: "Three-Tier Root CA"},
		NotBefore:             time.Unix(tEarly-7200, 0),
		NotAfter:              time.Unix(tLate+86400, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCA, err = x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}

	interKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1002),
		Subject:               pkix.Name{CommonName: "Three-Tier Intermediate CA"},
		NotBefore:             time.Unix(tEarly-7200, 0),
		NotAfter:              time.Unix(tLate+86400, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCA, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	interCA, err = x509.ParseCertificate(interDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1003),
		Subject:      pkix.Name{CommonName: "Three-Tier Signing Leaf"},
		NotBefore:    time.Unix(tEarly-3600, 0),
		NotAfter:     leafNotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, interCA, &leafKey.PublicKey, interKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err = x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return rootCA, interCA, leaf, leafKey
}

func rewriteX509DataCerts(sigEl *Element, certs ...*x509.Certificate) {
	ki := childElem(etreeEl(sigEl), NamespaceDS, elemKeyInfo)
	x509d := childElem(ki, NamespaceDS, "X509Data")
	for _, c := range append([]etree.Token(nil), x509d.Child...) {
		x509d.RemoveChild(c)
	}
	for _, cert := range certs {
		x509d.CreateElement("ds:X509Certificate").SetText(base64.StdEncoding.EncodeToString(cert.Raw))
	}
}

// TestUnorderedX509DataAndSigningCertBinding verifies leaf selection and INV-XADES-SIGNINGCERT-BINDING
// across root-first ds:X509Data bags, unordered V1 SigningCertificate lists, strict Cert[0] V2
// SigningCertificateV2 lists, and TS 101 903 §4.4.1 signed-KeyInfo binding.
func TestUnorderedX509DataAndSigningCertBinding(t *testing.T) {
	rootCA, interCA, leaf, leafKey := testThreeTierPKI(t, time.Unix(tLate, 0))
	roots := rootsOf(rootCA)

	t.Run("plain_xmldsig_root_first_x509data", func(t *testing.T) {
		doc := parseDoc(t, `<doc><item>hello</item></doc>`)
		sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf, interCA}}).SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		// Reorder ds:X509Data to [RootCA, IntermediateCA, Leaf] as PKCS#12/Java/Windows signers emit.
		rewriteX509DataCerts(sigEl, rootCA, interCA, leaf)

		v := &Verifier{Roots: roots, Now: fixedNow(tNow)}
		res, err := v.Verify(doc, sigEl)
		if err != nil {
			t.Fatalf("Verify root-first X509Data: %v", err)
		}
		if res.SigningCert == nil || !res.SigningCert.Equal(leaf) {
			t.Fatalf("SigningCert = %v, want leaf %q", res.SigningCert, leaf.Subject.CommonName)
		}
	})

	t.Run("xades_v2_root_first_x509data_and_expired_leaf_classification", func(t *testing.T) {
		expRoot, expInter, expLeaf, expLeafKey := testThreeTierPKI(t, time.Unix(tNow-60, 0))
		doc := parseDoc(t, `<doc><item>expired</item></doc>`)
		sigEl, err := (&Signer{
			Key:   expLeafKey,
			Certs: []*x509.Certificate{expLeaf, expInter},
			XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0)},
		}).SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		rewriteX509DataCerts(sigEl, expRoot, expInter, expLeaf)

		v := &Verifier{Roots: rootsOf(expRoot), Now: fixedNow(tNow)}
		rep := v.Validate(doc, sigEl, ProcessBasic)
		if rep.Indication != Indeterminate || rep.SubIndication != OutOfBoundsNoPOE {
			t.Fatalf("expired leaf in root-first X509Data: got %s/%s (%s), want Indeterminate/OutOfBoundsNoPOE",
				rep.Indication, rep.SubIndication, rep.Detail)
		}
		if rep.SigningCert == nil || !rep.SigningCert.Equal(expLeaf) {
			t.Fatalf("rep.SigningCert = %v, want expired leaf", rep.SigningCert)
		}
		if rep.XAdES == nil || len(rep.XAdES.Chains) != 0 {
			t.Fatalf("rep.XAdES = %v, want non-nil XAdES with Chains==nil on OutOfBoundsNoPOE", rep.XAdES)
		}
	})

	t.Run("v1_signing_certificate_unordered_ca_then_leaf_passes", func(t *testing.T) {
		doc := parseDoc(t, `<doc><item>v1</item></doc>`)
		s := &Signer{
			Key:   leafKey,
			Certs: []*x509.Certificate{leaf, interCA},
			XAdES: &XAdESProperties{
				SigningTime:          time.Unix(tEarly, 0),
				SigningCertificateV1: true,
			},
		}
		sigEl, err := s.SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		// Prepend interCA before leaf in V1 xades:SigningCertificate ([interCA, leaf]) and reorder
		// ds:X509Data to [rootCA, interCA, leaf].
		qp := findQualifyingProperties(etreeEl(sigEl))
		sc := xadesChild(xadesChild(xadesChild(qp, "SignedProperties"), "SignedSignatureProperties"), "SigningCertificate")
		leafCertEl := xadesChildren(sc, "Cert")[0]
		interCertEl, err := buildCert(interCA, AlgSHA256, true)
		if err != nil {
			t.Fatal(err)
		}
		sc.RemoveChild(leafCertEl)
		sc.AddChild(interCertEl)
		sc.AddChild(leafCertEl)
		rewriteX509DataCerts(sigEl, rootCA, interCA, leaf)

		cfg, err := s.config()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg); err != nil {
			t.Fatal(err)
		}

		v := &Verifier{Roots: roots, Now: fixedNow(tNow)}
		xres, err := v.VerifyXAdES(doc, sigEl)
		if err != nil {
			t.Fatalf("VerifyXAdES unordered V1 SigningCertificate: %v", err)
		}
		if !xres.SigningCert.Equal(leaf) {
			t.Fatalf("SigningCert = %v, want leaf", xres.SigningCert)
		}
	})

	t.Run("v2_signing_certificate_ca_at_cert0_rejected", func(t *testing.T) {
		doc := parseDoc(t, `<doc><item>v2</item></doc>`)
		s := &Signer{
			Key:   leafKey,
			Certs: []*x509.Certificate{leaf, interCA},
			XAdES: &XAdESProperties{
				SigningTime: time.Unix(tEarly, 0),
			},
		}
		sigEl, err := s.SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		// Prepend interCA before leaf in V2 xades:SigningCertificateV2 ([interCA, leaf]); EN 319 132-1
		// §5.2.2 mandates Cert[0] is the signing certificate, so this MUST fail INV-XADES-SIGNINGCERT-BINDING.
		qp := findQualifyingProperties(etreeEl(sigEl))
		sc2 := xadesChild(xadesChild(xadesChild(qp, "SignedProperties"), "SignedSignatureProperties"), "SigningCertificateV2")
		leafCertEl := xadesChildren(sc2, "Cert")[0]
		interCertEl, err := buildCert(interCA, AlgSHA256, false)
		if err != nil {
			t.Fatal(err)
		}
		sc2.RemoveChild(leafCertEl)
		sc2.AddChild(interCertEl)
		sc2.AddChild(leafCertEl)
		rewriteX509DataCerts(sigEl, rootCA, interCA, leaf)

		cfg, err := s.config()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg); err != nil {
			t.Fatal(err)
		}

		v := &Verifier{Roots: roots, Now: fixedNow(tNow)}
		if _, err := v.VerifyXAdES(doc, sigEl); err == nil || !strings.Contains(err.Error(), "INV-XADES-SIGNINGCERT-BINDING") {
			t.Fatalf("V2 SigningCertificateV2 with CA at Cert[0]: got %v, want INV-XADES-SIGNINGCERT-BINDING error", err)
		}
		rep := v.Validate(doc, sigEl, ProcessBasic)
		if rep.Indication != Indeterminate || rep.SubIndication != SigConstraintsFailure || rep.XAdES != nil || rep.SigningCert != nil {
			t.Fatalf("Validate V2 CA at Cert[0]: got %s/%s XAdES=%v SigningCert=%v",
				rep.Indication, rep.SubIndication, rep.XAdES, rep.SigningCert)
		}
	})

	t.Run("legacy_keyinfo_reference_binding_opt_in_and_stripping_defense", func(t *testing.T) {
		buildKeyInfoBound := func(t *testing.T, signKeyInfo bool, strippingTransform bool) (*Document, *Element) {
			t.Helper()
			doc := parseDoc(t, `<doc><item>ts101903-4.4.1</item></doc>`)
			s := &Signer{
				Key:              leafKey,
				Certs:            []*x509.Certificate{leaf, interCA},
				Canonicalization: AlgC14N10,
				XAdES: &XAdESProperties{
					SigningTime:          time.Unix(tEarly, 0),
					SigningCertificateV1: true,
				},
			}
			sigEl, err := s.SignEnveloped(doc, doc.Root())
			if err != nil {
				t.Fatal(err)
			}
			// Remove SigningCertificate from SignedSignatureProperties.
			qp := findQualifyingProperties(etreeEl(sigEl))
			ssp := xadesChild(xadesChild(qp, "SignedProperties"), "SignedSignatureProperties")
			if sc := xadesChild(ssp, "SigningCertificate"); sc != nil {
				ssp.RemoveChild(sc)
			}
			ki := childElem(etreeEl(sigEl), NamespaceDS, elemKeyInfo)
			ki.CreateAttr(attrID, "Certificate1")
			rewriteX509DataCerts(sigEl, rootCA, interCA, leaf)

			if signKeyInfo {
				si := childElem(etreeEl(sigEl), NamespaceDS, elemSignedInfo)
				certRef := si.CreateElement("ds:Reference")
				certRef.CreateAttr(attrURI, "#Certificate1")
				txs := certRef.CreateElement("ds:Transforms")
				if strippingTransform {
					st := txs.CreateElement("ds:Transform")
					st.CreateAttr(attrAlgorithm, string(AlgEnvelopedSignature))
				}
				c14nTx := txs.CreateElement("ds:Transform")
				c14nTx.CreateAttr(attrAlgorithm, string(AlgC14N10))
				dm := certRef.CreateElement("ds:DigestMethod")
				dm.CreateAttr(attrAlgorithm, string(AlgSHA256))
				certRef.CreateElement("ds:DigestValue")
			}

			cfg, err := s.config()
			if err != nil {
				t.Fatal(err)
			}
			if err := s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg); err != nil {
				t.Fatal(err)
			}
			return doc, sigEl
		}

		doc, sigEl := buildKeyInfoBound(t, true, false)
		// DefaultPolicy (and FacturaePolicy(false)) must reject missing SigningCertificate(V2).
		if _, err := (&Verifier{Roots: roots, Policy: FacturaePolicy(false), Now: fixedNow(tNow)}).VerifyXAdES(doc, sigEl); err == nil {
			t.Fatal("VerifyXAdES without AllowKeyInfoReferenceBinding must reject missing SigningCertificate")
		}
		// FacturaePolicy(true) enables AllowKeyInfoReferenceBinding and accepts signed ds:KeyInfo.
		legacyVerifier := &Verifier{Roots: roots, Policy: FacturaePolicy(true), Now: fixedNow(tNow)}
		if _, err := legacyVerifier.VerifyXAdES(doc, sigEl); err != nil {
			t.Fatalf("VerifyXAdES with AllowKeyInfoReferenceBinding and signed KeyInfo: %v", err)
		}
		// Unsigned KeyInfo must still be rejected even when AllowKeyInfoReferenceBinding is true.
		uDoc, uSig := buildKeyInfoBound(t, false, false)
		if _, err := legacyVerifier.VerifyXAdES(uDoc, uSig); err == nil {
			t.Fatal("VerifyXAdES accepted missing SigningCertificate with unsigned KeyInfo")
		}
		// KeyInfo reference carrying enveloped-signature transform (stripping ds:Signature/ds:KeyInfo) must fail closed.
		sDoc, sSig := buildKeyInfoBound(t, true, true)
		if _, err := legacyVerifier.VerifyXAdES(sDoc, sSig); err == nil {
			t.Fatal("VerifyXAdES accepted KeyInfo reference carrying signature-stripping transform")
		}
	})
}

// TestSingleElementMultipleIDAttrsRejected verifies INV-DUP-ID-REJECTED when a single element
// carries two recognized ID attributes (Id and xml:id), both with identical and conflicting values.
func TestSingleElementMultipleIDAttrsRejected(t *testing.T) {
	kp := rsaKey(t)
	for _, xmlSrc := range []string{
		`<root><item Id="target" xml:id="target">payload</item></root>`,
		`<root><item Id="target" xml:id="other">payload</item></root>`,
	} {
		doc := parseDoc(t, xmlSrc)
		if _, err := resolveID(etreeDoc(doc).Root(), "target", defaultIDAttrs); err == nil || !strings.Contains(err.Error(), "multiple ID attributes") {
			t.Fatalf("resolveID(%s) = %v, want multiple-ID-attributes error", xmlSrc, err)
		}
		// Also verify Sign and Verify reject ambiguous #target resolution end-to-end.
		if _, err := (&Signer{Key: kp.priv}).Sign(doc, &Request{
			Parent:     doc.Root(),
			References: []RefSpec{{URI: "#target", Transforms: []TransformSpec{{Algorithm: AlgExcC14N}}}},
		}); err == nil {
			t.Fatalf("Sign(%s) accepted element carrying multiple recognized ID attributes", xmlSrc)
		}
	}
}

// TestDuplicateAttrRejectedOnFromEtreeAndForeignPrefixedAttrsIgnored verifies INV-DUP-ATTR at
// Parse and verifier entry (including direct FromEtree trees) and confirms unprefixedAttr never
// wildcards foreign-prefixed attributes.
func TestDuplicateAttrRejectedOnFromEtreeAndForeignPrefixedAttrsIgnored(t *testing.T) {
	t.Run("duplicate_attr_rejected_on_from_etree", func(t *testing.T) {
		kp := rsaKey(t)
		doc := parseDoc(t, `<doc><item>ok</item></doc>`)
		sigEl, err := (&Signer{Key: kp.priv}).SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		// Construct duplicate expanded attributes directly on the etree tree, bypassing Parse.
		item := etreeDoc(doc).Root().FindElement("item")
		item.CreateAttr("xmlns:p1", "urn:dup")
		item.CreateAttr("xmlns:p2", "urn:dup")
		item.CreateAttr("p1:k", "first")
		item.CreateAttr("p2:k", "second")

		wrapped := FromEtree(etreeDoc(doc))
		v := pinnedKey(kp.pub)
		if _, err := v.Verify(wrapped, sigEl); !errors.Is(err, ErrDuplicateAttribute) {
			t.Fatalf("Verify on FromEtree with duplicate expanded attrs: got %v, want ErrDuplicateAttribute", err)
		}
		if _, err := v.VerifyDocument(wrapped); !errors.Is(err, ErrDuplicateAttribute) {
			t.Fatalf("VerifyDocument on FromEtree with duplicate expanded attrs: got %v, want ErrDuplicateAttribute", err)
		}
		rep := v.Validate(wrapped, sigEl, ProcessBasic)
		if rep.Indication != Failed || rep.SubIndication != FormatFailure {
			t.Fatalf("Validate on duplicate expanded attrs: got %s/%s, want Failed/FormatFailure", rep.Indication, rep.SubIndication)
		}
	})

	t.Run("foreign_prefixed_attributes_ignored", func(t *testing.T) {
		ca, caKey := testCA(t)
		leaf, leafKey := testLeaf(t, ca, caKey)
		roots := rootsOf(ca)

		// 1. Foreign-prefixed evil:Algorithm on SignatureMethod must NOT satisfy required unprefixed Algorithm.
		doc1 := parseDoc(t, `<doc><item>x</item></doc>`)
		sig1, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}}).SignEnveloped(doc1, doc1.Root())
		if err != nil {
			t.Fatal(err)
		}
		sm := childElem(childElem(etreeEl(sig1), NamespaceDS, elemSignedInfo), NamespaceDS, elemSignatureMethod)
		alg := unprefixedAttr(sm, attrAlgorithm)
		sm.RemoveAttr(attrAlgorithm)
		sm.CreateAttr("xmlns:evil", "urn:evil")
		sm.CreateAttr("evil:Algorithm", alg)
		parsedSig1, err := ParseSignature(sig1)
		if err != nil {
			t.Fatal(err)
		}
		if parsedSig1.SignedInfo.SignatureMethod != "" {
			t.Fatalf("ParseSignature honored foreign-prefixed evil:Algorithm: got %q, want empty", parsedSig1.SignedInfo.SignatureMethod)
		}
		if _, err := (&Verifier{Roots: roots, Now: fixedNow(tNow)}).Verify(doc1, sig1); !errors.Is(err, ErrAlgorithmNotAllowed) {
			t.Fatalf("Verify honored foreign-prefixed evil:Algorithm: got %v, want ErrAlgorithmNotAllowed", err)
		}

		// 2. Foreign-prefixed evil:Type="...#SignedProperties" on Reference must NOT count as SignedProperties Type.
		doc2 := parseDoc(t, `<doc><item>x</item></doc>`)
		s2 := &Signer{
			Key:   leafKey,
			Certs: []*x509.Certificate{leaf},
			XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0)},
		}
		sig2, err := s2.SignEnveloped(doc2, doc2.Root())
		if err != nil {
			t.Fatal(err)
		}
		si2 := childElem(etreeEl(sig2), NamespaceDS, elemSignedInfo)
		for _, r := range childElems(si2, NamespaceDS, elemReference) {
			if unprefixedAttr(r, attrType) == XAdESSignedPropertiesType {
				r.RemoveAttr(attrType)
				r.CreateAttr("xmlns:evil", "urn:evil")
				r.CreateAttr("evil:Type", XAdESSignedPropertiesType)
			}
		}
		cfg2, _ := s2.config()
		if err := s2.signInPlace(etreeDoc(doc2), etreeEl(sig2), cfg2); err != nil {
			t.Fatal(err)
		}
		if _, err := (&Verifier{Roots: roots, Now: fixedNow(tNow)}).VerifyXAdES(doc2, sig2); err == nil {
			t.Fatal("VerifyXAdES honored foreign-prefixed evil:Type on SignedProperties Reference")
		}

		// 3. Foreign-prefixed evil:Target on QualifyingProperties must NOT satisfy @Target check.
		doc3 := parseDoc(t, `<doc><item>x</item></doc>`)
		sig3, err := s2.SignEnveloped(doc3, doc3.Root())
		if err != nil {
			t.Fatal(err)
		}
		qp3 := findQualifyingProperties(etreeEl(sig3))
		origTarget := unprefixedAttr(qp3, attrTarget)
		qp3.RemoveAttr(attrTarget)
		qp3.CreateAttr("xmlns:evil", "urn:evil")
		qp3.CreateAttr("evil:Target", origTarget)
		if _, err := (&Verifier{Roots: roots, Now: fixedNow(tNow)}).VerifyXAdES(doc3, sig3); err == nil {
			t.Fatal("VerifyXAdES honored foreign-prefixed evil:Target on QualifyingProperties")
		}
	})
}

// TestLegacyXAdESNamespaceAndVersionedSignedPropertiesType verifies Policy.AllowLegacyXAdES
// accepts NamespaceXAdES122 and versioned #SignedProperties Reference/@Type URIs, while
// DefaultPolicy and CheckBaseline reject them.
func TestLegacyXAdESNamespaceAndVersionedSignedPropertiesType(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	roots := rootsOf(ca)

	for _, spType := range []string{
		NamespaceXAdES122 + "SignedProperties",
		NamespaceXAdES + "SignedProperties",
		NamespaceXAdES141 + "SignedProperties",
	} {
		t.Run(spType, func(t *testing.T) {
			doc := parseDoc(t, `<doc><item>legacy-xades</item></doc>`)
			s := &Signer{
				Key:              leafKey,
				Certs:            []*x509.Certificate{leaf},
				Canonicalization: AlgC14N10,
				XAdES: &XAdESProperties{
					SigningTime: time.Unix(tEarly, 0),
				},
			}
			sigEl, err := s.SignEnveloped(doc, doc.Root())
			if err != nil {
				t.Fatal(err)
			}
			// Rewrite QualifyingProperties xmlns:xades to v1.2.2# if testing v1.2.2#, and set Reference/@Type.
			if strings.HasPrefix(spType, NamespaceXAdES122) {
				qp := findQualifyingProperties(etreeEl(sigEl))
				qp.RemoveAttr("xmlns:xades")
				qp.CreateAttr("xmlns:xades", NamespaceXAdES122)
			}
			si := childElem(etreeEl(sigEl), NamespaceDS, elemSignedInfo)
			for _, r := range childElems(si, NamespaceDS, elemReference) {
				if unprefixedAttr(r, attrType) == XAdESSignedPropertiesType {
					r.RemoveAttr(attrType)
					r.CreateAttr(attrType, spType)
				}
			}
			cfg, err := s.config()
			if err != nil {
				t.Fatal(err)
			}
			if err := s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg); err != nil {
				t.Fatal(err)
			}

			// Strict DefaultPolicy must reject.
			if _, err := (&Verifier{Roots: roots, Now: fixedNow(tNow)}).VerifyXAdES(doc, sigEl); err == nil {
				t.Fatalf("DefaultPolicy accepted legacy %s", spType)
			}
			// CheckBaseline must also reject versioned Reference/@Type or v1.2.2# namespace.
			if err := CheckBaseline(sigEl, BaselineBB); err == nil {
				t.Fatalf("CheckBaseline accepted legacy %s", spType)
			}
			// FacturaePolicy(false) (AllowLegacyXAdES: true) accepts it.
			legacyPol := DefaultPolicy()
			legacyPol.AllowLegacyXAdES = true
			if _, err := (&Verifier{Roots: roots, Policy: legacyPol, Now: fixedNow(tNow)}).VerifyXAdES(doc, sigEl); err != nil {
				t.Fatalf("AllowLegacyXAdES rejected %s: %v", spType, err)
			}
		})
	}
}

// TestSigningTimeTimezoneLessXSDDateTime verifies XML Schema §3.2.7 timezone-less SigningTime
// values parse as UTC while malformed lexical values fail closed.
func TestSigningTimeTimezoneLessXSDDateTime(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	roots := rootsOf(ca)

	signWithTimeText := func(t *testing.T, rawTime string) (*Document, *Element) {
		t.Helper()
		doc := parseDoc(t, `<doc><item>time</item></doc>`)
		s := &Signer{
			Key:   leafKey,
			Certs: []*x509.Certificate{leaf},
			XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0)},
		}
		sigEl, err := s.SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		qp := findQualifyingProperties(etreeEl(sigEl))
		st := xadesChild(xadesChild(xadesChild(qp, "SignedProperties"), "SignedSignatureProperties"), "SigningTime")
		st.SetText(rawTime)
		cfg, err := s.config()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg); err != nil {
			t.Fatal(err)
		}
		return doc, sigEl
	}

	valid := []struct {
		lex  string
		want time.Time
	}{
		{"2024-03-15T10:30:00", time.Date(2024, 3, 15, 10, 30, 0, 0, time.UTC)},
		{"2024-03-15T10:30:00.25", time.Date(2024, 3, 15, 10, 30, 0, 250_000_000, time.UTC)},
		{"2024-03-15T10:30:00Z", time.Date(2024, 3, 15, 10, 30, 0, 0, time.UTC)},
	}
	v := &Verifier{Roots: roots, Now: fixedNow(tNow)}
	for _, tc := range valid {
		doc, sigEl := signWithTimeText(t, tc.lex)
		xres, err := v.VerifyXAdES(doc, sigEl)
		if err != nil {
			t.Fatalf("VerifyXAdES(%q): %v", tc.lex, err)
		}
		if !xres.SigningTime.Equal(tc.want) {
			t.Errorf("SigningTime(%q) = %v, want %v", tc.lex, xres.SigningTime, tc.want)
		}
	}

	for _, bad := range []string{
		"2024-03-15",
		"2024-03-15 10:30:00",
		"2024-03-15 10:30:00Z",
		"2024-03-15T10:30:00.",
		"2024-03-15T10:30:00z",
		"2024-02-30T10:30:00",
		"",
	} {
		doc, sigEl := signWithTimeText(t, bad)
		if _, err := v.VerifyXAdES(doc, sigEl); err == nil {
			t.Errorf("VerifyXAdES accepted malformed SigningTime %q", bad)
		}
	}
}

// TestKeyFuncEnforcesKeyStrength confirms INV-ALG-ALLOWLIST key-size enforcement applies to keys
// returned by Verifier.KeyFunc, not only KeyInfo keys.
func TestKeyFuncEnforcesKeyStrength(t *testing.T) {
	ca, caKey := testCA(t)
	weakCert, weakKey := testRSA1024Leaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><item>weak</item></doc>`)
	sigEl, err := (&Signer{
		Key:   weakKey,
		Certs: []*x509.Certificate{weakCert},
		XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0)},
	}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	kf := func(*KeyInfo, AlgorithmID) (crypto.PublicKey, error) { return &weakKey.PublicKey, nil }
	if _, err := (&Verifier{KeyFunc: kf, Now: fixedNow(tNow)}).Verify(doc, sigEl); err == nil {
		t.Fatal("DefaultPolicy (MinRSABits=2048) accepted 1024-bit RSA key from KeyFunc")
	}
	rep := (&Verifier{KeyFunc: kf, Now: fixedNow(tNow)}).Validate(doc, sigEl, ProcessBasic)
	if rep.Indication != Indeterminate || rep.SubIndication != SigConstraintsFailure || rep.XAdES != nil {
		t.Fatalf("Validate weak KeyFunc key: got %s/%s XAdES=%v, want Indeterminate/SigConstraintsFailure with nil XAdES",
			rep.Indication, rep.SubIndication, rep.XAdES)
	}
	pol := DefaultPolicy()
	pol.MinRSABits = 1024
	if _, err := (&Verifier{KeyFunc: kf, Policy: pol, Now: fixedNow(tNow)}).Verify(doc, sigEl); err != nil {
		t.Fatalf("MinRSABits=1024 rejected 1024-bit KeyFunc key: %v", err)
	}
}

// TestValidateNilRootsNoCertificateChainFound confirms Verifier.Validate maps nil Roots to
// Indeterminate / NoCertificateChainFound (never SigConstraintsFailure), populates SigningCert and
// XAdES when cryptographic and XAdES structural/imprint invariants hold, and leaves XAdES nil on
// any cryptographic, structural, or timestamp-imprint failure.
func TestValidateNilRootsNoCertificateChainFound(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	tsa := newTestTSA(t)
	tsa.now = time.Unix(tEarly+10, 0)

	t.Run("nil_roots_bb_and_bt_yield_no_certificate_chain_found_with_xades", func(t *testing.T) {
		doc := parseDoc(t, `<doc><item>intact</item></doc>`)
		sigEl, err := (&Signer{
			Key:   leafKey,
			Certs: []*x509.Certificate{leaf},
			XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0)},
		}).SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		if err := ExtendT(doc, sigEl, tsa, ExtendTOptions{}); err != nil {
			t.Fatal(err)
		}

		for _, proc := range []ValidationProcess{ProcessBasic, ProcessWithTime, ProcessArchival} {
			// With both Roots==nil and TSARoots==nil: NoCertificateChainFound, Chains==nil, and untrusted
			// timestamp tokens are NOT exposed as validated SignatureTimeStamps.
			rep := (&Verifier{Now: fixedNow(tNow)}).Validate(doc, sigEl, proc)
			if rep.Indication != Indeterminate || rep.SubIndication != NoCertificateChainFound {
				t.Fatalf("proc=%v nil-roots Validate: got %s/%s (%s), want Indeterminate/NoCertificateChainFound",
					proc, rep.Indication, rep.SubIndication, rep.Detail)
			}
			if rep.SigningCert == nil || !rep.SigningCert.Equal(leaf) {
				t.Fatalf("proc=%v SigningCert = %v, want leaf", proc, rep.SigningCert)
			}
			if rep.XAdES == nil || len(rep.XAdES.Chains) != 0 || len(rep.XAdES.SignatureTimeStamps) != 0 {
				t.Fatalf("proc=%v nil-TSARoots XAdES = %+v, want non-nil with Chains==nil and 0 trusted SignatureTimeStamps", proc, rep.XAdES)
			}

			// With Roots==nil and TSARoots==tsa.roots: NoCertificateChainFound, Chains==nil, and the
			// TSA-anchored SignatureTimeStamp IS populated on XAdES.
			repWithTSA := (&Verifier{TSARoots: tsa.roots, Now: fixedNow(tNow)}).Validate(doc, sigEl, proc)
			if repWithTSA.Indication != Indeterminate || repWithTSA.SubIndication != NoCertificateChainFound {
				t.Fatalf("proc=%v nil-roots+TSARoots Validate: got %s/%s", proc, repWithTSA.Indication, repWithTSA.SubIndication)
			}
			if repWithTSA.XAdES == nil || len(repWithTSA.XAdES.SignatureTimeStamps) != 1 {
				t.Fatalf("proc=%v with TSARoots XAdES = %+v, want 1 validated SignatureTimeStamp", proc, repWithTSA.XAdES)
			}
		}
	})

	t.Run("valid_roots_nil_tsaroots_populates_xades_unless_imprint_tampered", func(t *testing.T) {
		doc := parseDoc(t, `<doc><item>bt</item></doc>`)
		sigEl, err := (&Signer{
			Key:   leafKey,
			Certs: []*x509.Certificate{leaf},
			XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0)},
		}).SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		if err := ExtendT(doc, sigEl, tsa, ExtendTOptions{}); err != nil {
			t.Fatal(err)
		}

		vNoTSA := &Verifier{Roots: rootsOf(ca), Now: fixedNow(tNow)}
		rep := vNoTSA.Validate(doc, sigEl, ProcessBasic)
		if rep.Indication != Indeterminate || rep.SubIndication != SigConstraintsFailure {
			t.Fatalf("nil TSARoots Validate = %s/%s, want Indeterminate/SigConstraintsFailure", rep.Indication, rep.SubIndication)
		}
		if rep.SigningCert == nil || rep.XAdES == nil {
			t.Fatalf("intact B-T without TSARoots must populate SigningCert and XAdES")
		}

		// Tamper the SignatureTimeStamp imprint by appending a second SignatureTimeStamp minted over wrong octets.
		badToken, err := tsa.Timestamp(t.Context(), []byte("wrong-imprint-octets"), crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		usp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "UnsignedProperties"), "UnsignedSignatureProperties")
		ets := xadesChild(xadesChild(usp, "SignatureTimeStamp"), "EncapsulatedTimeStamp")
		ets.SetText(base64.StdEncoding.EncodeToString(badToken))

		badRep := vNoTSA.Validate(doc, sigEl, ProcessBasic)
		if badRep.Indication != Indeterminate || badRep.SubIndication != SigConstraintsFailure || badRep.XAdES != nil || badRep.SigningCert != nil {
			t.Fatalf("tampered timestamp imprint: got %s/%s XAdES=%v SigningCert=%v, want XAdES==nil & SigningCert==nil",
				badRep.Indication, badRep.SubIndication, badRep.XAdES, badRep.SigningCert)
		}
	})

	t.Run("bad_signature_keeps_xades_nil", func(t *testing.T) {
		doc := parseDoc(t, `<doc><item>sigfail</item></doc>`)
		sigEl, err := (&Signer{
			Key:   leafKey,
			Certs: []*x509.Certificate{leaf},
			XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0)},
		}).SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		sv := childElem(etreeEl(sigEl), NamespaceDS, elemSignatureValue)
		rawSig, err := decodeBase64(sv.Text())
		if err != nil {
			t.Fatal(err)
		}
		rawSig[0] ^= 0xff
		sv.SetText(base64.StdEncoding.EncodeToString(rawSig))

		rep := (&Verifier{Now: fixedNow(tNow)}).Validate(doc, sigEl, ProcessBasic)
		if rep.Indication != Failed || rep.SubIndication != SigCryptoFailure || rep.XAdES != nil || rep.SigningCert != nil {
			t.Fatalf("corrupted SignatureValue: got %s/%s XAdES=%v SigningCert=%v",
				rep.Indication, rep.SubIndication, rep.XAdES, rep.SigningCert)
		}
	})
}

// TestDataObjectPropertiesResolveSignedManifestReferenceIDs verifies DataObjectFormat and
// CommitmentTypeIndication ObjectReference attributes can target Reference/@Id elements inside a
// signed ds:Manifest, while rejecting Reference/@Id elements inside an unsigned ds:Manifest.
func TestDataObjectPropertiesResolveSignedManifestReferenceIDs(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	roots := rootsOf(ca)

	t.Run("signed_manifest_reference_id_accepted", func(t *testing.T) {
		doc := parseDoc(t, `<doc><part Id="d1">alpha</part></doc>`)
		s := &Signer{
			Key:   leafKey,
			Certs: []*x509.Certificate{leaf},
			XAdES: &XAdESProperties{
				SigningTime: time.Unix(tEarly, 0),
				DataObjectFormats: []DataObjectFormat{{
					ObjectReference: "#mref-1",
					MimeType:        "application/xml",
				}},
				CommitmentTypes: []CommitmentType{{
					Identifier:       "http://uri.etsi.org/01903/v1.2.2#ProofOfOrigin",
					ObjectReferences: []string{"#mref-1"},
				}},
			},
		}
		sigEl, err := s.Sign(doc, &Request{
			Parent: doc.Root(),
			Manifests: []ManifestSpec{{
				Id: "mani-1",
				References: []RefSpec{{
					Id:  "mref-1",
					URI: "#d1",
				}},
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		xres, err := (&Verifier{Roots: roots, Now: fixedNow(tNow)}).VerifyXAdES(doc, sigEl)
		if err != nil {
			t.Fatalf("VerifyXAdES with DataObjectFormat targeting signed Manifest Reference/@Id: %v", err)
		}
		if xres.SignedProperties == nil {
			t.Fatal("SignedProperties == nil")
		}
	})

	t.Run("unsigned_manifest_reference_id_rejected", func(t *testing.T) {
		doc := parseDoc(t, `<doc><part Id="d1">alpha</part></doc>`)
		unManiObj := etree.NewElement("ds:Object")
		unMani := unManiObj.CreateElement("ds:Manifest")
		unMani.CreateAttr(attrID, "unsigned-mani")
		mr := unMani.CreateElement("ds:Reference")
		mr.CreateAttr(attrID, "unsigned-mref")
		mr.CreateAttr(attrURI, "#d1")
		dm := mr.CreateElement("ds:DigestMethod")
		dm.CreateAttr(attrAlgorithm, string(AlgSHA256))
		mr.CreateElement("ds:DigestValue").SetText(base64.StdEncoding.EncodeToString(make([]byte, 32)))

		s := &Signer{
			Key:   leafKey,
			Certs: []*x509.Certificate{leaf},
			XAdES: &XAdESProperties{
				SigningTime: time.Unix(tEarly, 0),
				DataObjectFormats: []DataObjectFormat{{
					ObjectReference: "#unsigned-mref",
					MimeType:        "application/xml",
				}},
			},
		}
		sigEl, err := s.Sign(doc, &Request{
			Parent: doc.Root(),
			References: []RefSpec{{
				URI:        "#d1",
				Transforms: []TransformSpec{{Algorithm: AlgExcC14N}},
			}},
			Objects: []*Element{FromEtreeElement(unManiObj)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := (&Verifier{Roots: roots, Now: fixedNow(tNow)}).VerifyXAdES(doc, sigEl); err == nil {
			t.Fatal("VerifyXAdES accepted DataObjectFormat targeting an unsigned ds:Manifest Reference/@Id")
		}
	})
}

// TestSignatureExclusionXPathStrictnessAndNamespaceAgnosticIdiom verifies structural child checks,
// optional whitespace before '(', and the namespace-agnostic local-name()/namespace-uri() idiom in
// isSignatureExclusionXPath.
func TestSignatureExclusionXPathStrictnessAndNamespaceAgnosticIdiom(t *testing.T) {
	// 1. Child element inside <ds:XPath> must fail closed.
	withInnerChild := xpathTransformEl("ds", NamespaceDS, "not(ancestor-or-self::ds:Signature)")
	withInnerChild.ChildElements()[0].CreateElement("injected")
	if isSignatureExclusionXPath(withInnerChild) {
		t.Error("isSignatureExclusionXPath accepted <ds:XPath> carrying a child element")
	}

	// 2. Extra sibling element under <ds:Transform> must fail closed.
	withSibling := xpathTransformEl("ds", NamespaceDS, "not(ancestor-or-self::ds:Signature)")
	withSibling.CreateElement("ds:XPath").SetText("not(ancestor-or-self::ds:Signature)")
	if isSignatureExclusionXPath(withSibling) {
		t.Error("isSignatureExclusionXPath accepted <ds:Transform> carrying multiple child elements")
	}

	// 3. Optional whitespace after 'not' and namespace-agnostic local-name()/namespace-uri() forms.
	cases := []struct {
		name string
		expr string
		want bool
	}{
		{"space_after_not", "not (ancestor-or-self::ds:Signature)", true},
		{"ns_agnostic_single_quotes", "not(ancestor-or-self::*[local-name()='Signature' and namespace-uri()='http://www.w3.org/2000/09/xmldsig#'])", true},
		{"ns_agnostic_double_quotes_reversed", `not ( ancestor-or-self::* [ namespace-uri() = "http://www.w3.org/2000/09/xmldsig#" and local-name() = "Signature" ] )`, true},
		{"ns_agnostic_or_rejected", "not(ancestor-or-self::*[local-name()='Signature' or namespace-uri()='http://www.w3.org/2000/09/xmldsig#'])", false},
		{"ns_agnostic_wrong_ns", "not(ancestor-or-self::*[local-name()='Signature' and namespace-uri()='http://evil.example/ns'])", false},
		{"ns_agnostic_wrong_local", "not(ancestor-or-self::*[local-name()='Object' and namespace-uri()='http://www.w3.org/2000/09/xmldsig#'])", false},
	}
	const src = `<root xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:Signature><x>1</x></ds:Signature><keep>ok</keep></root>`
	oracle := canonMinusSignaturesOracle(t, src)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			txEl := etree.NewElement("ds:Transform")
			txEl.CreateAttr(attrAlgorithm, string(AlgXPath))
			xp := txEl.CreateElement("ds:XPath")
			xp.CreateAttr("xmlns:ds", NamespaceDS)
			xp.SetText(tc.expr)
			if got := isSignatureExclusionXPath(txEl); got != tc.want {
				t.Fatalf("isSignatureExclusionXPath(%q) = %v, want %v", tc.expr, got, tc.want)
			}
			if tc.want {
				ref := &Reference{HasURI: true, URI: "", DigestMethod: AlgSHA256, Transforms: []Transform{{Algorithm: AlgXPath, el: txEl}}}
				got, err := referenceDigestInput(ref, etreeDoc(parseDoc(t, src)), defaultIDAttrs)
				if err != nil {
					t.Fatalf("referenceDigestInput(%q): %v", tc.expr, err)
				}
				if !bytes.Equal(got, oracle) {
					t.Fatalf("octets(%q) = %q, want %q", tc.expr, got, oracle)
				}
			}
		})
	}
}

// TestNilDocumentAndElementHelpersAndDataReferencesFiltering verifies nil-receiver safety on
// Document and Element wrappers and confirms Result.DataReferences excludes non-payload references.
func TestNilDocumentAndElementHelpersAndDataReferencesFiltering(t *testing.T) {
	var nilDoc *Document
	if b, err := nilDoc.Bytes(); b != nil || err == nil {
		t.Errorf("nilDoc.Bytes() = (%v, %v), want (nil, error)", b, err)
	}
	var buf bytes.Buffer
	if n, err := nilDoc.WriteTo(&buf); n != 0 || err == nil {
		t.Errorf("nilDoc.WriteTo() = (%d, %v), want (0, error)", n, err)
	}
	if nilDoc.Root() != nil {
		t.Error("nilDoc.Root() != nil")
	}

	var nilEl *Element
	if nilEl.Tag() != "" || nilEl.NamespaceURI() != "" || nilEl.Text() != "" || nilEl.Children() != nil {
		t.Error("nilEl accessors returned non-empty values")
	}
	if _, err := nilEl.CanonicalBytes(); err == nil {
		t.Error("nilEl.CanonicalBytes() = nil error, want error")
	}

	var nilRes *Result
	if nilRes.DataReferences() != nil {
		t.Error("nilRes.DataReferences() != nil")
	}

	// Verify DataReferences excludes references targeting an element INSIDE ds:KeyInfo (e.g. X509Data)
	// as well as SignedProperties, CountersignedSignature, and Manifest references.
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><payload Id="p1">hello</payload></doc>`)
	s := &Signer{
		Key:   leafKey,
		Certs: []*x509.Certificate{leaf},
		XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0)},
	}
	sigEl, err := s.Sign(doc, &Request{
		Parent: doc.Root(),
		References: []RefSpec{{
			URI:        "#p1",
			Transforms: []TransformSpec{{Algorithm: AlgExcC14N}},
		}},
		Manifests: []ManifestSpec{{
			Id:         "m1",
			References: []RefSpec{{URI: "#p1"}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Add Id="x509d-1" to ds:X509Data inside ds:KeyInfo and sign it via a ds:Reference.
	ki := childElem(etreeEl(sigEl), NamespaceDS, elemKeyInfo)
	x509d := childElem(ki, NamespaceDS, "X509Data")
	x509d.CreateAttr(attrID, "x509d-1")
	si := childElem(etreeEl(sigEl), NamespaceDS, elemSignedInfo)
	xr := si.CreateElement("ds:Reference")
	xr.CreateAttr(attrURI, "#x509d-1")
	txs := xr.CreateElement("ds:Transforms")
	txs.CreateElement("ds:Transform").CreateAttr(attrAlgorithm, string(AlgExcC14N))
	xr.CreateElement("ds:DigestMethod").CreateAttr(attrAlgorithm, string(AlgSHA256))
	xr.CreateElement("ds:DigestValue")
	cfg, err := s.config()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg); err != nil {
		t.Fatal(err)
	}

	xres, err := (&Verifier{Roots: rootsOf(ca), Now: fixedNow(tNow)}).VerifyXAdES(doc, sigEl)
	if err != nil {
		t.Fatalf("VerifyXAdES: %v", err)
	}
	dataRefs := xres.DataReferences()
	if len(dataRefs) != 1 || dataRefs[0].Reference.URI != "#p1" {
		t.Fatalf("DataReferences = %+v, want single #p1 reference", dataRefs)
	}
	if got := string(dataRefs[0].DigestInput); got != `<payload Id="p1">hello</payload>` {
		t.Fatalf("DigestInput = %q, want <payload Id=\"p1\">hello</payload>", got)
	}
}

// TestArchivalUsesVerifiedSigningCert verifies ProcessArchival threads rep.SigningCert directly
// into buildLTAContextParsed (never re-selecting an unverified sibling certificate from X509Data)
// and populates rep.Chain when past-signature validation recovers a signature to Passed.
func TestArchivalUsesVerifiedSigningCert(t *testing.T) {
	t.Run("revoked_signer_cannot_ride_unrevoked_sibling_in_x509data", func(t *testing.T) {
		attackerCert, attackerKey, ca, caKey := expiredLeaf(t)
		// Issue a second expired leaf under the SAME CA that is NOT revoked.
		validKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		validTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(777001),
			Subject:      pkix.Name{CommonName: "Unrevoked Expired Sibling"},
			NotBefore:    attackerCert.NotBefore,
			NotAfter:     attackerCert.NotAfter,
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		}
		validDER, err := x509.CreateCertificate(rand.Reader, validTmpl, ca, &validKey.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		validSibling, err := x509.ParseCertificate(validDER)
		if err != nil {
			t.Fatal(err)
		}

		// Issue a CRL at crlThis (> gSts) that revokes attackerCert with RevocationTime = revBefore
		// (< gSts), while leaving validSibling unrevoked: under the unverified-leaf bug, validSibling
		// has validationTime = leafNA (> gSts) and falsely recovers to Passed, whereas verified
		// attackerCert slides validationTime to revBefore (< gSts) and is rejected!
		const revBefore = leafNB + 86_400
		crlTmpl := &x509.RevocationList{
			Number:     big.NewInt(1),
			ThisUpdate: time.Unix(crlThis, 0),
			NextUpdate: time.Unix(crlNext, 0),
			RevokedCertificateEntries: []x509.RevocationListEntry{{
				SerialNumber:   attackerCert.SerialNumber,
				RevocationTime: time.Unix(revBefore, 0),
			}},
		}
		crl, err := x509.CreateRevocationList(rand.Reader, crlTmpl, ca, caKey)
		if err != nil {
			t.Fatal(err)
		}

		doc := parseDoc(t, `<doc><item>archival-binding</item></doc>`)
		s := &Signer{
			Key:   attackerKey,
			Certs: []*x509.Certificate{attackerCert},
			XAdES: &XAdESProperties{
				SigningTime:          time.Unix(gSts, 0),
				SigningCertificateV1: true,
			},
		}
		sigEl, err := s.SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		// Prepend validSibling in both V1 SigningCertificate ([validSibling, attackerCert]) and
		// ds:X509Data ([validSibling, attackerCert]) so an unverified selector would pick validSibling.
		qp := findQualifyingProperties(etreeEl(sigEl))
		sc := xadesChild(xadesChild(xadesChild(qp, "SignedProperties"), "SignedSignatureProperties"), "SigningCertificate")
		attackerCertEl := xadesChildren(sc, "Cert")[0]
		siblingCertEl, err := buildCert(validSibling, AlgSHA256, true)
		if err != nil {
			t.Fatal(err)
		}
		sc.RemoveChild(attackerCertEl)
		sc.AddChild(siblingCertEl)
		sc.AddChild(attackerCertEl)
		rewriteX509DataCerts(sigEl, validSibling, attackerCert)

		cfg, err := s.config()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg); err != nil {
			t.Fatal(err)
		}

		tsa := newTestTSA(t)
		tsa.now = time.Unix(gSts, 0)
		if err := ExtendT(doc, sigEl, tsa, ExtendTOptions{}); err != nil {
			t.Fatal(err)
		}
		extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{crl}})
		tsa.now = time.Unix(gAts, 0)
		if err := ExtendLTA(doc, sigEl, tsa, ExtendLTAOptions{
			TimeStampValidationData: &ValidationData{Certificates: []*x509.Certificate{tsa.caCert, tsa.cert}},
		}); err != nil {
			t.Fatal(err)
		}

		v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Now: fixedNow(tNow)}
		rep := v.Validate(doc, sigEl, ProcessArchival)
		if rep.Indication == Passed {
			t.Fatalf("ProcessArchival recovered a signature made with a pre-signing revoked certificate by switching to X509Data[0]!")
		}
	})

	t.Run("valid_archival_recovery_populates_rep_chain", func(t *testing.T) {
		leaf, leafKey, ca, caKey := expiredLeaf(t)
		tsa := newTestTSA(t)
		crl := revokingCRL(t, ca, caKey, time.Unix(crlThis, 0), time.Unix(crlNext, 0))
		doc, sigEl := signBLTA(t, leaf, leafKey, tsa, gSts, crl, gAts)
		v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Now: fixedNow(tNow)}
		rep := v.Validate(doc, sigEl, ProcessArchival)
		if rep.Indication != Passed {
			t.Fatalf("ProcessArchival = %s/%s (%s), want Passed", rep.Indication, rep.SubIndication, rep.Detail)
		}
		if len(rep.Chain) < 2 || !rep.Chain[0].Equal(leaf) || !rep.Chain[len(rep.Chain)-1].Equal(ca) {
			t.Fatalf("ProcessArchival rep.Chain = %v, want recovered [leaf, ..., ca]", rep.Chain)
		}
	})
}

// TestPayloadBytesDigestInputIsolation verifies all three INV-REF-IS-WHAT-APP-READS live-DOM
// differentials: AlgBase64 sets Element=nil and ignores un-digested child elements, enveloping
// AlgExcC14N ds:Object does not inherit unsigned xml:* attributes from ds:Signature, and #id with
// AlgEnvelopedSignature strips the excluded ds:Signature subtree.
func TestPayloadBytesDigestInputIsolation(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	v := &Verifier{Roots: rootsOf(ca), Now: fixedNow(tNow)}

	t.Run("algbase64_sets_element_nil_and_ignores_injected_child_elements", func(t *testing.T) {
		const realPayload = `<Invoice><Amount>100.00</Amount></Invoice>`
		obj := etree.NewElement("ds:Object")
		obj.CreateAttr(attrID, "b64-obj")
		// Inject an un-digested child element carrying attributes (ignored by AlgBase64's stringValue)
		// alongside the base64 character data.
		evil := obj.CreateElement("Invoice")
		evil.CreateAttr("Amount", "999999.99")
		obj.CreateText(base64.StdEncoding.EncodeToString([]byte(realPayload)))

		doc := parseDoc(t, `<root/>`)
		s := &Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}}
		sigEl, err := s.Sign(doc, &Request{
			Parent: doc.Root(),
			References: []RefSpec{{
				URI:        "#b64-obj",
				Transforms: []TransformSpec{{Algorithm: AlgBase64}},
			}},
			Objects: []*Element{FromEtreeElement(obj)},
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := v.Verify(doc, sigEl)
		if err != nil {
			t.Fatalf("Verify AlgBase64: %v", err)
		}
		refs := res.DataReferences()
		if len(refs) != 1 {
			t.Fatalf("DataReferences len = %d, want 1", len(refs))
		}
		if refs[0].Element != nil {
			t.Fatalf("AlgBase64 ValidatedReference.Element = %v, want nil", refs[0].Element)
		}
		got, err := refs[0].PayloadBytes()
		if err != nil {
			t.Fatalf("PayloadBytes: %v", err)
		}
		if string(got) != realPayload {
			t.Fatalf("PayloadBytes = %q, want %q", got, realPayload)
		}
	})

	t.Run("enveloping_excc14n_unsigned_signature_ancestor_attrs_not_inherited", func(t *testing.T) {
		payloadDoc := parseDoc(t, `<fe:Facturae xmlns:fe="urn:fe"><Amount>100</Amount></fe:Facturae>`)
		s := &Signer{
			Key:              leafKey,
			Certs:            []*x509.Certificate{leaf},
			Canonicalization: AlgExcC14N,
			XAdES:            &XAdESProperties{SigningTime: time.Unix(tEarly, 0)},
		}
		envDoc, err := s.SignEnveloping(payloadDoc.Root())
		if err != nil {
			t.Fatal(err)
		}
		// Post-signing attacker injects unsigned xml:lang and xmlns:evil onto root <ds:Signature>.
		sigRaw := etreeEl(envDoc.Root())
		sigRaw.CreateAttr("xml:lang", "attacker-injected")
		sigRaw.CreateAttr("xmlns:evil", "urn:evil")

		xres, err := v.VerifyXAdES(envDoc, envDoc.Root())
		if err != nil {
			t.Fatalf("VerifyXAdES: %v", err)
		}
		payload, err := xres.DataReferences()[0].PayloadBytes()
		if err != nil {
			t.Fatalf("PayloadBytes: %v", err)
		}
		if strings.Contains(string(payload), "attacker-injected") || strings.Contains(string(payload), "urn:evil") || strings.Contains(string(payload), "xml:lang") {
			t.Fatalf("PayloadBytes leaked unsigned ds:Signature ancestor attributes: %s", payload)
		}
		if !strings.Contains(string(payload), `xmlns:fe="urn:fe"`) || !strings.Contains(string(payload), `<Amount>100</Amount>`) {
			t.Fatalf("PayloadBytes missing signed payload content: %s", payload)
		}
	})

	t.Run("same_doc_id_with_enveloped_signature_strips_signature_in_payload_bytes", func(t *testing.T) {
		doc := parseDoc(t, `<root><Order Id="ord1"><Amount>50</Amount></Order></root>`)
		orderEl := FromEtreeElement(etreeDoc(doc).Root().FindElement("Order"))
		s := &Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}}
		sigEl, err := s.Sign(doc, &Request{
			Parent: orderEl,
			References: []RefSpec{{
				URI:        "#ord1",
				Transforms: []TransformSpec{{Algorithm: AlgEnvelopedSignature}, {Algorithm: AlgExcC14N}},
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := v.Verify(doc, sigEl)
		if err != nil {
			t.Fatalf("Verify #ord1: %v", err)
		}
		payload, err := res.DataReferences()[0].PayloadBytes()
		if err != nil {
			t.Fatalf("PayloadBytes: %v", err)
		}
		if strings.Contains(string(payload), "Signature") {
			t.Fatalf("PayloadBytes retained excluded ds:Signature subtree: %s", payload)
		}
		if string(payload) != `<Order Id="ord1"><Amount>50</Amount></Order>` {
			t.Fatalf("PayloadBytes = %s", payload)
		}
	})
}

// TestMultiRootAndTopLevelTextRejected verifies single-root and whitespace-only top-level text
// enforcement across Parse, FromEtree verification, and c14n.
func TestMultiRootAndTopLevelTextRejected(t *testing.T) {
	kp := rsaKey(t)
	v := pinnedKey(kp.pub)

	for _, bad := range []string{
		"",
		"   ",
		"<!-- comment only -->",
		"<a/><b/>",
		"outside<a/>",
		"<a/>outside",
	} {
		if _, err := ParseString(bad); err == nil {
			t.Errorf("ParseString(%q) succeeded, want error", bad)
		}
	}

	// FromEtree with a second root element appended after signing must be rejected.
	doc := parseDoc(t, `<doc><item>signed</item></doc>`)
	sigEl, err := (&Signer{Key: kp.priv}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	etreeDoc(doc).CreateElement("unsignedSecondRoot")
	if _, err := v.Verify(FromEtree(etreeDoc(doc)), sigEl); err == nil {
		t.Error("Verify accepted a multi-root FromEtree document")
	}
	if _, err := c14n.CanonicalizeDocument(c14n.Options{Version: c14n.V10}, etreeDoc(doc)); err == nil {
		t.Error("CanonicalizeDocument accepted a multi-root document")
	}

	// FromEtree with top-level non-whitespace CharData must be rejected.
	doc2 := parseDoc(t, `<doc><item>signed</item></doc>`)
	sig2, err := (&Signer{Key: kp.priv}).SignEnveloped(doc2, doc2.Root())
	if err != nil {
		t.Fatal(err)
	}
	etreeDoc(doc2).CreateText("unsigned-top-level-text")
	if _, err := v.Verify(FromEtree(etreeDoc(doc2)), sig2); err == nil {
		t.Error("Verify accepted a FromEtree document with top-level non-whitespace text")
	}
	if _, err := c14n.CanonicalizeDocument(c14n.Options{Version: c14n.V10}, etreeDoc(doc2)); err == nil {
		t.Error("CanonicalizeDocument accepted top-level non-whitespace text")
	}
	if _, err := c14n.CanonicalizeDocument(c14n.Options{Version: c14n.V10}, nil); err == nil {
		t.Error("CanonicalizeDocument(nil) succeeded, want error")
	}
}

// TestXAdESMaxOccursCardinality verifies XAdES maxOccurs="1" schema cardinality enforcement and
// confirms that when both V1 SigningCertificate and V2 SigningCertificateV2 are present, both must
// bind the signing certificate.
func TestXAdESMaxOccursCardinality(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	otherLeaf, _ := testLeaf(t, ca, caKey)
	roots := rootsOf(ca)
	v := &Verifier{Roots: roots, Now: fixedNow(tNow)}

	newSigned := func(t *testing.T) (*Document, *Element, *Signer) {
		t.Helper()
		doc := parseDoc(t, `<doc><item Id="d1">x</item></doc>`)
		s := &Signer{
			Key:   leafKey,
			Certs: []*x509.Certificate{leaf},
			XAdES: &XAdESProperties{
				SigningTime:       time.Unix(tEarly, 0),
				DataObjectFormats: []DataObjectFormat{{ObjectReference: "#r1", MimeType: "text/xml"}},
				SignaturePolicy: &SignaturePolicy{
					Identifier:   "urn:policy:1",
					DigestMethod: AlgSHA256,
					DigestValue:  make([]byte, 32),
				},
			},
		}
		sigEl, err := s.Sign(doc, &Request{
			Parent:     doc.Root(),
			References: []RefSpec{{Id: "r1", URI: "#d1", Transforms: []TransformSpec{{Algorithm: AlgExcC14N}}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := ExtendLT(doc, sigEl, &ValidationData{
			Certificates: []*x509.Certificate{ca},
			CRLs:         [][]byte{revokingCRL(t, ca, caKey, time.Unix(revPast, 0), time.Unix(revFuture, 0))},
		}); err != nil {
			t.Fatal(err)
		}
		return doc, sigEl, s
	}

	dupCases := []struct {
		name   string
		mutate func(t *testing.T, doc *Document, sigEl *Element, s *Signer)
	}{
		{"two_qualifying_properties_separate_objects", func(t *testing.T, _ *Document, sigEl *Element, _ *Signer) {
			qpCopy := findQualifyingProperties(etreeEl(sigEl)).Copy()
			if sp2 := xadesChild(qpCopy, "SignedProperties"); sp2 != nil {
				sp2.RemoveAttr(attrID)
				sp2.CreateAttr(attrID, "dup-qp-sp")
			}
			obj2 := etreeEl(sigEl).CreateElement("ds:Object")
			obj2.AddChild(qpCopy)
		}},
		{"two_signed_properties", func(t *testing.T, doc *Document, sigEl *Element, s *Signer) {
			qp := findQualifyingProperties(etreeEl(sigEl))
			spCopy := xadesChild(qp, "SignedProperties").Copy()
			spCopy.RemoveAttr(attrID)
			spCopy.CreateAttr(attrID, "dup-sp")
			qp.AddChild(spCopy)
			cfg, _ := s.config()
			_ = s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg)
		}},
		{"two_signed_signature_properties", func(t *testing.T, doc *Document, sigEl *Element, s *Signer) {
			sp := xadesChild(findQualifyingProperties(etreeEl(sigEl)), "SignedProperties")
			sp.AddChild(xadesChild(sp, "SignedSignatureProperties").Copy())
			cfg, _ := s.config()
			_ = s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg)
		}},
		{"two_signed_data_object_properties", func(t *testing.T, doc *Document, sigEl *Element, s *Signer) {
			sp := xadesChild(findQualifyingProperties(etreeEl(sigEl)), "SignedProperties")
			sp.AddChild(xadesChild(sp, "SignedDataObjectProperties").Copy())
			cfg, _ := s.config()
			_ = s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg)
		}},
		{"two_signing_times", func(t *testing.T, doc *Document, sigEl *Element, s *Signer) {
			ssp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "SignedProperties"), "SignedSignatureProperties")
			ssp.AddChild(xadesChild(ssp, "SigningTime").Copy())
			cfg, _ := s.config()
			_ = s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg)
		}},
		{"two_signing_certificate_v2", func(t *testing.T, doc *Document, sigEl *Element, s *Signer) {
			ssp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "SignedProperties"), "SignedSignatureProperties")
			ssp.AddChild(xadesChild(ssp, "SigningCertificateV2").Copy())
			cfg, _ := s.config()
			_ = s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg)
		}},
		{"two_signature_policy_identifiers", func(t *testing.T, doc *Document, sigEl *Element, s *Signer) {
			ssp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "SignedProperties"), "SignedSignatureProperties")
			ssp.AddChild(xadesChild(ssp, "SignaturePolicyIdentifier").Copy())
			cfg, _ := s.config()
			_ = s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg)
		}},
		{"two_unsigned_properties", func(t *testing.T, _ *Document, sigEl *Element, _ *Signer) {
			qp := findQualifyingProperties(etreeEl(sigEl))
			qp.AddChild(xadesChild(qp, "UnsignedProperties").Copy())
		}},
		{"two_unsigned_signature_properties", func(t *testing.T, _ *Document, sigEl *Element, _ *Signer) {
			up := xadesChild(findQualifyingProperties(etreeEl(sigEl)), "UnsignedProperties")
			up.AddChild(xadesChild(up, "UnsignedSignatureProperties").Copy())
		}},
		{"two_certificate_values", func(t *testing.T, _ *Document, sigEl *Element, _ *Signer) {
			usp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "UnsignedProperties"), "UnsignedSignatureProperties")
			usp.AddChild(xadesChild(usp, "CertificateValues").Copy())
		}},
		{"two_revocation_values", func(t *testing.T, _ *Document, sigEl *Element, _ *Signer) {
			usp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "UnsignedProperties"), "UnsignedSignatureProperties")
			usp.AddChild(xadesChild(usp, "RevocationValues").Copy())
		}},
		{"prepended_duplicate_complete_certificate_refs", func(t *testing.T, doc *Document, sigEl *Element, _ *Signer) {
			if err := ExtendC(doc, sigEl, &CompleteRefs{Certificates: []*x509.Certificate{ca}}, ExtendCOptions{}); err != nil {
				t.Fatal(err)
			}
			usp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "UnsignedProperties"), "UnsignedSignatureProperties")
			ccrName := "CompleteCertificateRefsV2"
			if xadesChild(usp, ccrName) == nil {
				ccrName = "CompleteCertificateRefs"
			}
			realCCR := xadesChild(usp, ccrName)
			decoy, err := buildCompleteCertificateRefs([]*x509.Certificate{otherLeaf}, AlgSHA256, false, ccrName == "CompleteCertificateRefsV2")
			if err != nil {
				t.Fatal(err)
			}
			usp.InsertChildAt(realCCR.Index(), decoy)
		}},
		{"duplicate_v1_complete_certificate_refs", func(t *testing.T, _ *Document, sigEl *Element, _ *Signer) {
			usp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "UnsignedProperties"), "UnsignedSignatureProperties")
			ccr1, err := buildCompleteCertificateRefs([]*x509.Certificate{otherLeaf}, AlgSHA256, false, false)
			if err != nil {
				t.Fatal(err)
			}
			ccr2, err := buildCompleteCertificateRefs([]*x509.Certificate{ca}, AlgSHA256, false, false)
			if err != nil {
				t.Fatal(err)
			}
			usp.AddChild(ccr1)
			usp.AddChild(ccr2)
		}},
		{"duplicate_cert_refs_in_complete_certificate_refs", func(t *testing.T, _ *Document, sigEl *Element, _ *Signer) {
			usp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "UnsignedProperties"), "UnsignedSignatureProperties")
			ccr, err := buildCompleteCertificateRefs([]*x509.Certificate{ca}, AlgSHA256, false, true)
			if err != nil {
				t.Fatal(err)
			}
			usp.AddChild(ccr)
			ccr.AddChild(xadesChild(ccr, "CertRefs").Copy())
		}},
		{"duplicate_complete_revocation_refs", func(t *testing.T, _ *Document, sigEl *Element, _ *Signer) {
			crl := revokingCRL(t, ca, caKey, time.Unix(revPast, 0), time.Unix(revFuture, 0))
			usp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "UnsignedProperties"), "UnsignedSignatureProperties")
			crr1, err := buildCompleteRevocationRefs([][]byte{crl}, nil, AlgSHA256)
			if err != nil {
				t.Fatal(err)
			}
			usp.AddChild(crr1)
			usp.AddChild(crr1.Copy())
		}},
		{"duplicate_crl_refs_in_complete_revocation_refs", func(t *testing.T, _ *Document, sigEl *Element, _ *Signer) {
			crl := revokingCRL(t, ca, caKey, time.Unix(revPast, 0), time.Unix(revFuture, 0))
			usp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "UnsignedProperties"), "UnsignedSignatureProperties")
			crr, err := buildCompleteRevocationRefs([][]byte{crl}, nil, AlgSHA256)
			if err != nil {
				t.Fatal(err)
			}
			usp.AddChild(crr)
			crr.AddChild(xadesChild(crr, "CRLRefs").Copy())
		}},
		{"duplicate_signer_role_v2", func(t *testing.T, doc *Document, sigEl *Element, s *Signer) {
			ssp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "SignedProperties"), "SignedSignatureProperties")
			ssp.CreateElement("xades:SignerRoleV2")
			ssp.CreateElement("xades:SignerRoleV2")
			cfg, _ := s.config()
			_ = s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg)
		}},
		{"duplicate_signature_production_place_v2", func(t *testing.T, doc *Document, sigEl *Element, s *Signer) {
			ssp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "SignedProperties"), "SignedSignatureProperties")
			ssp.CreateElement("xades:SignatureProductionPlaceV2")
			ssp.CreateElement("xades:SignatureProductionPlaceV2")
			cfg, _ := s.config()
			_ = s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg)
		}},
		{"duplicate_unsigned_data_object_properties", func(t *testing.T, _ *Document, sigEl *Element, _ *Signer) {
			up := xadesChild(findQualifyingProperties(etreeEl(sigEl)), "UnsignedProperties")
			up.CreateElement("xades:UnsignedDataObjectProperties")
			up.CreateElement("xades:UnsignedDataObjectProperties")
		}},
		{"duplicate_signature_policy_store", func(t *testing.T, _ *Document, sigEl *Element, _ *Signer) {
			usp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "UnsignedProperties"), "UnsignedSignatureProperties")
			usp.CreateElement("xades:SignaturePolicyStore")
			usp.CreateElement("xades:SignaturePolicyStore")
		}},
		{"duplicate_crl_values_in_any_validation_data", func(t *testing.T, _ *Document, sigEl *Element, _ *Signer) {
			usp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "UnsignedProperties"), "UnsignedSignatureProperties")
			avd := usp.CreateElement("xades:AnyValidationData")
			rv := avd.CreateElement("xades:RevocationValues")
			rv.CreateElement("xades:CRLValues")
			rv.CreateElement("xades:CRLValues")
		}},
	}
	for _, tc := range dupCases {
		t.Run(tc.name, func(t *testing.T) {
			doc, sigEl, s := newSigned(t)
			tc.mutate(t, doc, sigEl, s)
			if _, err := v.VerifyXAdES(doc, sigEl); err == nil {
				t.Fatalf("%s: VerifyXAdES accepted duplicate singleton element", tc.name)
			}
			if rep := v.Validate(doc, sigEl, ProcessBasic); rep.Indication == Passed || rep.XAdES != nil {
				t.Fatalf("%s: Validate = %s/%s XAdES=%v", tc.name, rep.Indication, rep.SubIndication, rep.XAdES)
			}
		})
	}

	// Both V1 SigningCertificate and V2 SigningCertificateV2 present: if V2 matches leaf and V1
	// digests otherLeaf, VerifyXAdES must reject (both must bind leaf).
	t.Run("both_v1_and_v2_present_requires_both_to_match", func(t *testing.T) {
		doc, sigEl, s := newSigned(t)
		ssp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "SignedProperties"), "SignedSignatureProperties")
		sc1 := ssp.CreateElement("xades:SigningCertificate")
		badCertEl, err := buildCert(otherLeaf, AlgSHA256, true)
		if err != nil {
			t.Fatal(err)
		}
		sc1.AddChild(badCertEl)
		cfg, _ := s.config()
		if err := s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg); err != nil {
			t.Fatal(err)
		}
		if _, err := v.VerifyXAdES(doc, sigEl); err == nil {
			t.Fatal("VerifyXAdES accepted mismatched V1 SigningCertificate alongside valid V2")
		}
	})
}

// TestSigningCertificateIssuerSerialValidationAndPolicyDigestSelection verifies V1 IssuerSerial
// and V2 IssuerSerialV2 ASN.1 validation and policy-aware digest filtering in leaf selection.
func TestSigningCertificateIssuerSerialValidationAndPolicyDigestSelection(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	roots := rootsOf(ca)
	v := &Verifier{Roots: roots, Now: fixedNow(tNow)}

	t.Run("v1_issuer_serial_checks", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			mutate func(certEl *etree.Element)
		}{
			{"missing_issuer_serial", func(certEl *etree.Element) {
				certEl.RemoveChild(xadesChild(certEl, "IssuerSerial"))
			}},
			{"empty_issuer_name", func(certEl *etree.Element) {
				childElem(xadesChild(certEl, "IssuerSerial"), NamespaceDS, "X509IssuerName").SetText("   ")
			}},
			{"hex_serial_rejected", func(certEl *etree.Element) {
				childElem(xadesChild(certEl, "IssuerSerial"), NamespaceDS, "X509SerialNumber").SetText("0x10")
			}},
			{"wrong_serial_rejected", func(certEl *etree.Element) {
				wrong := new(big.Int).Add(leaf.SerialNumber, big.NewInt(1))
				childElem(xadesChild(certEl, "IssuerSerial"), NamespaceDS, "X509SerialNumber").SetText(wrong.String())
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				doc := parseDoc(t, `<doc><item>v1-is</item></doc>`)
				s := &Signer{
					Key:   leafKey,
					Certs: []*x509.Certificate{leaf},
					XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0), SigningCertificateV1: true},
				}
				sigEl, err := s.SignEnveloped(doc, doc.Root())
				if err != nil {
					t.Fatal(err)
				}
				sc := xadesChild(xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "SignedProperties"), "SignedSignatureProperties"), "SigningCertificate")
				tc.mutate(xadesChild(sc, "Cert"))
				cfg, _ := s.config()
				if err := s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg); err != nil {
					t.Fatal(err)
				}
				if _, err := v.VerifyXAdES(doc, sigEl); err == nil {
					t.Fatalf("%s: VerifyXAdES accepted invalid V1 IssuerSerial", tc.name)
				}
			})
		}
	})

	t.Run("v2_issuer_serial_v2_checks", func(t *testing.T) {
		wrongSerialCert := *leaf
		wrongSerialCert.SerialNumber = new(big.Int).Add(leaf.SerialNumber, big.NewInt(99))
		wrongSerialDER, err := essIssuerSerialDER(&wrongSerialCert)
		if err != nil {
			t.Fatal(err)
		}
		otherIssuerRDN, err := asn1.Marshal(pkix.Name{CommonName: "Different Issuer CA", Country: []string{"FR"}}.ToRDNSequence())
		if err != nil {
			t.Fatal(err)
		}
		wrongIssuerCert := *leaf
		wrongIssuerCert.RawIssuer = otherIssuerRDN
		wrongIssuerDER, err := essIssuerSerialDER(&wrongIssuerCert)
		if err != nil {
			t.Fatal(err)
		}
		trailingDER, _ := essIssuerSerialDER(leaf)
		trailingDER = append(trailingDER, 0x05, 0x00) // trailing ASN.1 NULL

		for _, tc := range []struct {
			name string
			text string
		}{
			{"bad_base64", "!!!not-base64!!!"},
			{"bad_asn1", base64.StdEncoding.EncodeToString([]byte{0x02, 0x01, 0x01})},
			{"trailing_asn1_garbage", base64.StdEncoding.EncodeToString(trailingDER)},
			{"wrong_serial", base64.StdEncoding.EncodeToString(wrongSerialDER)},
			{"wrong_issuer", base64.StdEncoding.EncodeToString(wrongIssuerDER)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				doc := parseDoc(t, `<doc><item>v2-is</item></doc>`)
				s := &Signer{
					Key:   leafKey,
					Certs: []*x509.Certificate{leaf},
					XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0)},
				}
				sigEl, err := s.SignEnveloped(doc, doc.Root())
				if err != nil {
					t.Fatal(err)
				}
				sc2 := xadesChild(xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "SignedProperties"), "SignedSignatureProperties"), "SigningCertificateV2")
				xadesChild(xadesChild(sc2, "Cert"), "IssuerSerialV2").SetText(tc.text)
				cfg, _ := s.config()
				if err := s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg); err != nil {
					t.Fatal(err)
				}
				if _, err := v.VerifyXAdES(doc, sigEl); err == nil {
					t.Fatalf("%s: VerifyXAdES accepted invalid V2 IssuerSerialV2", tc.name)
				}
			})
		}

		// Optionality: omitting IssuerSerialV2 completely on SigningCertificateV2 remains valid per EN 319 132-1 §5.2.2.
		doc := parseDoc(t, `<doc><item>v2-no-is</item></doc>`)
		s := &Signer{
			Key:   leafKey,
			Certs: []*x509.Certificate{leaf},
			XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0)},
		}
		sigEl, err := s.SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		sc2 := xadesChild(xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "SignedProperties"), "SignedSignatureProperties"), "SigningCertificateV2")
		certEl := xadesChild(sc2, "Cert")
		certEl.RemoveChild(xadesChild(certEl, "IssuerSerialV2"))
		cfg, _ := s.config()
		if err := s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg); err != nil {
			t.Fatal(err)
		}
		if _, err := v.VerifyXAdES(doc, sigEl); err != nil {
			t.Fatalf("SigningCertificateV2 without optional IssuerSerialV2 rejected: %v", err)
		}
	})

	t.Run("policy_digest_enforced_in_select_signing_certificate", func(t *testing.T) {
		// Issue certOld and certNew sharing the SAME public key! Put [certOld, certNew] in X509Data,
		// and list [Cert(certOld, SHA1), Cert(certNew, SHA256)] in V1 SigningCertificate.
		// Under DefaultPolicy (SHA-1 disallowed), selectSigningCertificate must pick certNew.
		newTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(888002),
			Subject:      pkix.Name{CommonName: "Renewed Same-Key Leaf"},
			NotBefore:    leaf.NotBefore,
			NotAfter:     leaf.NotAfter,
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		}
		newDER, err := x509.CreateCertificate(rand.Reader, newTmpl, ca, &leafKey.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		certNew, err := x509.ParseCertificate(newDER)
		if err != nil {
			t.Fatal(err)
		}

		doc := parseDoc(t, `<doc><item>same-key-rollover</item></doc>`)
		s := &Signer{
			Key:   leafKey,
			Certs: []*x509.Certificate{certNew},
			XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0), SigningCertificateV1: true},
		}
		sigEl, err := s.SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		sc := xadesChild(xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "SignedProperties"), "SignedSignatureProperties"), "SigningCertificate")
		newCertEl := xadesChild(sc, "Cert")
		oldSha1CertEl, err := buildCert(leaf, AlgSHA1, true)
		if err != nil {
			t.Fatal(err)
		}
		sc.RemoveChild(newCertEl)
		sc.AddChild(oldSha1CertEl)
		sc.AddChild(newCertEl)
		rewriteX509DataCerts(sigEl, leaf, certNew)

		cfg, _ := s.config()
		if err := s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg); err != nil {
			t.Fatal(err)
		}

		xres, err := v.VerifyXAdES(doc, sigEl)
		if err != nil {
			t.Fatalf("VerifyXAdES with [SHA1-certOld, SHA256-certNew] under DefaultPolicy: %v", err)
		}
		if !xres.SigningCert.Equal(certNew) {
			t.Fatalf("SigningCert = %v, want certNew (SHA-256 entry)", xres.SigningCert.Subject.CommonName)
		}
	})
}

// TestXPathTransformRejectsNonCharDataChildren verifies that processing instructions and child
// elements inside <ds:XPath> or Filter2 <XPath> fail closed rather than truncating el.Text(), while
// XML comments are skipped without dropping trailing character data.
func TestXPathTransformRejectsNonCharDataChildren(t *testing.T) {
	// 1. <?pi?> truncating malicious suffix in <ds:XPath> MUST fail closed.
	txPI := xpathTransformEl("ds", NamespaceDS, "not(ancestor-or-self::ds:Signature)")
	xpPI := txPI.ChildElements()[0]
	xpPI.CreateProcInst("pi", "x")
	xpPI.CreateText(" or true()")
	if isSignatureExclusionXPath(txPI) {
		t.Error("isSignatureExclusionXPath accepted <ds:XPath> containing a processing instruction")
	}

	// 2. <!--comment--> followed by malicious suffix MUST concatenate and fail closed, whereas a
	// benign <!--comment--> inside a valid expression is skipped per XML 1.0 §2.5.
	txCommentBad := xpathTransformEl("ds", NamespaceDS, "not(ancestor-or-self::ds:Signature)")
	xpCommentBad := txCommentBad.ChildElements()[0]
	xpCommentBad.CreateComment("c")
	xpCommentBad.CreateText(" or true()")
	if isSignatureExclusionXPath(txCommentBad) {
		t.Error("isSignatureExclusionXPath accepted <ds:XPath> where trailing text after comment altered the expression")
	}

	txCommentOK := xpathTransformEl("ds", NamespaceDS, "not(ancestor-or-self::ds:Signature)")
	xpCommentOK := txCommentOK.ChildElements()[0]
	xpCommentOK.CreateComment("benign comment")
	if !isSignatureExclusionXPath(txCommentOK) {
		t.Error("isSignatureExclusionXPath rejected valid <ds:XPath> containing a benign XML comment")
	}

	f2CommentOK := filter2TransformEl(string(AlgXPathFilter2), "subtract", "ds", NamespaceDS, "/descendant::ds:Signature")
	f2CommentOK.ChildElements()[0].CreateComment("benign comment")
	if !isSignatureSubtractFilter2(f2CommentOK) {
		t.Error("isSignatureSubtractFilter2 rejected valid <XPath> containing a benign XML comment")
	}

	// 3. <?pi?> or child element inside Filter2 <XPath> MUST fail closed.
	f2PI := filter2TransformEl(string(AlgXPathFilter2), "subtract", "ds", NamespaceDS, "/descendant::ds:Signature")
	f2XP := f2PI.ChildElements()[0]
	f2XP.CreateProcInst("pi", "x")
	f2XP.CreateText("/ds:Object")
	if isSignatureSubtractFilter2(f2PI) {
		t.Error("isSignatureSubtractFilter2 accepted <XPath> containing a processing instruction")
	}

	f2Elem := filter2TransformEl(string(AlgXPathFilter2), "subtract", "ds", NamespaceDS, "/descendant::ds:Signature")
	f2Elem.ChildElements()[0].CreateElement("nested")
	if isSignatureSubtractFilter2(f2Elem) {
		t.Error("isSignatureSubtractFilter2 accepted <XPath> containing a child element")
	}

	// 4. Multiple pure CharData tokens concatenate all parts (accepting valid split idiom, rejecting malicious tail).
	txSplitOK := etree.NewElement("ds:Transform")
	txSplitOK.CreateAttr(attrAlgorithm, string(AlgXPath))
	xpSplitOK := txSplitOK.CreateElement("ds:XPath")
	xpSplitOK.CreateAttr("xmlns:ds", NamespaceDS)
	xpSplitOK.CreateText("not(ancestor-or-self::")
	xpSplitOK.CreateText("ds:Signature)")
	if !isSignatureExclusionXPath(txSplitOK) {
		t.Error("isSignatureExclusionXPath rejected valid expression split across two CharData tokens")
	}

	txSplitBad := etree.NewElement("ds:Transform")
	txSplitBad.CreateAttr(attrAlgorithm, string(AlgXPath))
	xpSplitBad := txSplitBad.CreateElement("ds:XPath")
	xpSplitBad.CreateAttr("xmlns:ds", NamespaceDS)
	xpSplitBad.CreateText("not(ancestor-or-self::ds:Signature)")
	xpSplitBad.CreateText(" or true()")
	if isSignatureExclusionXPath(txSplitBad) {
		t.Error("isSignatureExclusionXPath truncated second CharData token")
	}
}

// TestUTF8AndReservedNamespaceRules verifies that invalid UTF-8, non-UTF-8 XML encoding
// declarations, reserved xml/xmlns bindings, and empty prefixed namespace undeclarations fail
// closed across Parse, FromEtree verification, and c14n.
func TestUTF8AndReservedNamespaceRules(t *testing.T) {
	// Valid UTF-8 declaration and valid explicit xml binding must succeed.
	for _, okXML := range []string{
		`<?xml version="1.0" encoding="UTF-8"?><a/>`,
		`<?xml version='1.0' encoding='utf-8'?><a xmlns:xml="http://www.w3.org/XML/1998/namespace" xml:lang="en"/>`,
	} {
		if _, err := ParseString(okXML); err != nil {
			t.Fatalf("ParseString(%q) unexpected error: %v", okXML, err)
		}
	}

	// Invalid UTF-8, non-UTF-8 encoding declarations, and illegal namespace bindings must fail.
	for _, bad := range [][]byte{
		[]byte("<a x=\"\xff\xfe\"/>"),
		[]byte("<a>\x80</a>"),
		[]byte(`<?xml version="1.0" encoding="ISO-8859-1"?><a/>`),
		[]byte(`<?xml version="1.0" encoding="US-ASCII"?><a/>`),
		[]byte(`<?xml version="1.0" encoding="UTF-16"?><a/>`),
		[]byte(`<a xmlns:xml="urn:not-xml"/>`),
		[]byte(`<a xmlns:other="http://www.w3.org/XML/1998/namespace"/>`),
		[]byte(`<a xmlns="http://www.w3.org/XML/1998/namespace"/>`),
		[]byte(`<a xmlns:xmlns="http://www.w3.org/2000/xmlns/"/>`),
		[]byte(`<a xmlns:p="http://www.w3.org/2000/xmlns/"/>`),
		[]byte(`<a xmlns="http://www.w3.org/2000/xmlns/"/>`),
		[]byte(`<a xmlns:p=""/>`),
	} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) succeeded, want error", bad)
		}
	}

	// Also verify FromEtree trees carrying invalid UTF-8, non-UTF-8 xml PI, or illegal xmlns:p="" are rejected.
	kp := rsaKey(t)
	v := pinnedKey(kp.pub)
	for _, tc := range []struct {
		name   string
		mutate func(d *etree.Document)
	}{
		{"invalid_utf8_attr", func(d *etree.Document) {
			d.Root().CreateAttr("bad", string([]byte{0xff, 0xfe}))
		}},
		{"non_utf8_xml_decl", func(d *etree.Document) {
			pi := &etree.ProcInst{Target: "xml", Inst: `version="1.0" encoding="ISO-8859-1"`}
			d.InsertChildAt(0, pi)
		}},
		{"empty_prefixed_xmlns", func(d *etree.Document) {
			d.Root().CreateAttr("xmlns:p", "")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := parseDoc(t, `<doc><item>x</item></doc>`)
			sigEl, err := (&Signer{Key: kp.priv}).SignEnveloped(doc, doc.Root())
			if err != nil {
				t.Fatal(err)
			}
			tc.mutate(etreeDoc(doc))
			if _, err := v.Verify(FromEtree(etreeDoc(doc)), sigEl); err == nil {
				t.Errorf("%s: Verify accepted invalid FromEtree document", tc.name)
			}
		})
	}
}

// TestChainErrPrecedenceBaselineSAVAndMissingTSAEKU verifies:
//   - chainErr precedes tsaTrustErr when TSARoots is nil (reporting NoCertificateChainFound /
//     OutOfBoundsNoPOE rather than SigConstraintsFailure);
//   - RequireBaseline clears SigningCert and XAdES even when Indication is Indeterminate;
//   - embedded TSA certificate EKU is enforced even when TSARoots is nil.
func TestChainErrPrecedenceBaselineSAVAndMissingTSAEKU(t *testing.T) {
	ca, caKey := testCA(t)
	otherCA, _ := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	tsa := newTestTSA(t)
	tsa.now = time.Unix(tEarly+10, 0)

	t.Run("unknown_ca_bt_without_tsaroots_reports_no_certificate_chain_found", func(t *testing.T) {
		doc := parseDoc(t, `<doc><item>bt</item></doc>`)
		sigEl, err := (&Signer{
			Key:   leafKey,
			Certs: []*x509.Certificate{leaf},
			XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0)},
		}).SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		if err := ExtendT(doc, sigEl, tsa, ExtendTOptions{}); err != nil {
			t.Fatal(err)
		}
		rep := (&Verifier{Roots: rootsOf(otherCA), TSARoots: nil, Now: fixedNow(tNow)}).Validate(doc, sigEl, ProcessBasic)
		if rep.Indication != Indeterminate || rep.SubIndication != NoCertificateChainFound {
			t.Fatalf("unknown CA + nil TSARoots: got %s/%s, want Indeterminate/NoCertificateChainFound", rep.Indication, rep.SubIndication)
		}
	})

	t.Run("expired_leaf_bt_without_tsaroots_reports_out_of_bounds_no_poe", func(t *testing.T) {
		expLeaf, expKey, expCA, _ := expiredLeaf(t)
		doc := parseDoc(t, `<doc><item>exp-bt</item></doc>`)
		sigEl, err := (&Signer{
			Key:   expKey,
			Certs: []*x509.Certificate{expLeaf},
			XAdES: &XAdESProperties{SigningTime: time.Unix(gSts, 0)},
		}).SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		if err := ExtendT(doc, sigEl, tsa, ExtendTOptions{}); err != nil {
			t.Fatal(err)
		}
		rep := (&Verifier{Roots: rootsOf(expCA), TSARoots: nil, Now: fixedNow(tNow)}).Validate(doc, sigEl, ProcessBasic)
		if rep.Indication != Indeterminate || rep.SubIndication != OutOfBoundsNoPOE {
			t.Fatalf("expired leaf + nil TSARoots: got %s/%s, want Indeterminate/OutOfBoundsNoPOE", rep.Indication, rep.SubIndication)
		}
	})

	t.Run("require_baseline_clears_xades_and_signing_cert_on_indeterminate", func(t *testing.T) {
		doc := parseDoc(t, `<doc><item>bb</item></doc>`)
		sigEl, err := (&Signer{
			Key:   leafKey,
			Certs: []*x509.Certificate{leaf},
			XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0)},
		}).SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		reqBLT := BaselineBLT
		rep := (&Verifier{RequireBaseline: &reqBLT, Now: fixedNow(tNow)}).Validate(doc, sigEl, ProcessBasic)
		if rep.Indication != Indeterminate || rep.XAdES != nil || rep.SigningCert != nil {
			t.Fatalf("Indeterminate failing RequireBaseline: got %s/%s XAdES=%v SigningCert=%v, want nil XAdES & SigningCert",
				rep.Indication, rep.SubIndication, rep.XAdES, rep.SigningCert)
		}
	})

	t.Run("non_timestamping_eku_rejected_even_when_tsaroots_nil", func(t *testing.T) {
		badTSA := tsa.withServerAuthLeaf(t, tsa.caCert, tsa.caKey)
		doc := parseDoc(t, `<doc><item>bad-eku</item></doc>`)
		sigEl, err := (&Signer{
			Key:   leafKey,
			Certs: []*x509.Certificate{leaf},
			XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0)},
		}).SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		if err := ExtendT(doc, sigEl, badTSA, ExtendTOptions{}); err != nil {
			t.Fatal(err)
		}
		rep := (&Verifier{Roots: rootsOf(ca), TSARoots: nil, Now: fixedNow(tNow)}).Validate(doc, sigEl, ProcessBasic)
		if rep.Indication != Indeterminate || rep.SubIndication != SigConstraintsFailure || rep.XAdES != nil || rep.SigningCert != nil {
			t.Fatalf("non-TSA EKU with nil TSARoots: got %s/%s XAdES=%v SigningCert=%v, want nil XAdES & SigningCert",
				rep.Indication, rep.SubIndication, rep.XAdES, rep.SigningCert)
		}
	})
}

// TestUTF8BOMSupportAndMalformedBOMRejected verifies XML 1.0 §4.3.3 single leading UTF-8 BOM
// handling across Parse, FromEtree verification, and c14n, while rejecting duplicate BOMs and
// whitespace between a BOM and the XML declaration.
func TestUTF8BOMSupportAndMalformedBOMRejected(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	v := &Verifier{Roots: rootsOf(ca), Now: fixedNow(tNow)}

	baseDoc := parseDoc(t, `<?xml version="1.0" encoding="UTF-8"?><Facturae><Total>121.00</Total></Facturae>`)
	if _, err := (&Signer{
		Key:   leafKey,
		Certs: []*x509.Certificate{leaf},
		XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0)},
	}).SignEnveloped(baseDoc, baseDoc.Root()); err != nil {
		t.Fatal(err)
	}
	signedBytes, err := baseDoc.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	withBOM := append([]byte{0xEF, 0xBB, 0xBF}, signedBytes...)

	// 1. Parse + VerifyDocument + VerifyXAdES + Validate on BOM-prefixed bytes with <?xml ...?>.
	parsedBOM, err := Parse(withBOM)
	if err != nil {
		t.Fatalf("Parse with leading UTF-8 BOM failed: %v", err)
	}
	reSerialized, err := parsedBOM.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.HasPrefix(reSerialized, []byte{0xEF, 0xBB, 0xBF}) {
		t.Fatal("Parse retained UTF-8 BOM as document character data (violates XML 1.0 §4.3.3)")
	}
	if _, err := v.VerifyDocument(parsedBOM); err != nil {
		t.Fatalf("VerifyDocument on BOM-prefixed XML failed: %v", err)
	}
	sigs := FindSignatures(parsedBOM.Root())
	if _, err := v.VerifyXAdES(parsedBOM, sigs[0]); err != nil {
		t.Fatalf("VerifyXAdES on BOM-prefixed XML failed: %v", err)
	}
	if rep := v.Validate(parsedBOM, sigs[0], ProcessBasic); rep.Indication != Passed {
		t.Fatalf("Validate on BOM-prefixed XML = %s/%s (%s)", rep.Indication, rep.SubIndication, rep.Detail)
	}

	// 2. Direct FromEtree caller where etree.ReadFromBytes kept "\xEF\xBB\xBF" at doc.Child[0] before <?xml ...?>.
	rawEtree := etree.NewDocument()
	if err := rawEtree.ReadFromBytes(withBOM); err != nil {
		t.Fatal(err)
	}
	fromEt := FromEtree(rawEtree)
	fromSigs := FindSignatures(fromEt.Root())
	if _, err := v.VerifyXAdES(fromEt, fromSigs[0]); err != nil {
		t.Fatalf("VerifyXAdES on FromEtree BOM + <?xml ...?> document failed: %v", err)
	}
	if _, err := c14n.CanonicalizeDocument(c14n.Options{Version: c14n.V10}, rawEtree); err != nil {
		t.Fatalf("CanonicalizeDocument on FromEtree BOM document failed: %v", err)
	}

	// 3. BOM without XML declaration (with and without leading newline after BOM).
	for _, validNoDecl := range []string{
		"\xEF\xBB\xBF<doc><x>1</x></doc>",
		"\xEF\xBB\xBF\n<doc><x>1</x></doc>",
	} {
		if _, err := ParseString(validNoDecl); err != nil {
			t.Fatalf("ParseString(%q) failed: %v", validNoDecl, err)
		}
		ed := etree.NewDocument()
		if err := ed.ReadFromString(validNoDecl); err != nil {
			t.Fatal(err)
		}
		gotC14N, err := c14n.CanonicalizeDocument(c14n.Options{Version: c14n.V10}, ed)
		if err != nil {
			t.Fatalf("CanonicalizeDocument(%q) failed: %v", validNoDecl, err)
		}
		if string(gotC14N) != "<doc><x>1</x></doc>" {
			t.Fatalf("CanonicalizeDocument(%q) = %q, want <doc><x>1</x></doc>", validNoDecl, gotC14N)
		}
	}

	// 4. Reject double BOM, BOM + space before <?xml ...?>, space before BOM, and non-first-token BOM.
	for _, bad := range []string{
		"\xEF\xBB\xBF\xEF\xBB\xBF<doc/>",
		"\xEF\xBB\xBF\xEF\xBB\xBF<?xml version=\"1.0\"?><doc/>",
		"\xEF\xBB\xBF <?xml version=\"1.0\"?><doc/>",
		" \xEF\xBB\xBF<doc/>",
	} {
		if _, err := ParseString(bad); err == nil {
			t.Errorf("ParseString(%q) succeeded, want error", bad)
		}
		ed := etree.NewDocument()
		if err := ed.ReadFromString(bad); err == nil {
			// Verify and CanonicalizeDocument on FromEtree must also reject malformed BOM layouts.
			if _, err := v.VerifyDocument(FromEtree(ed)); err == nil {
				t.Errorf("VerifyDocument(FromEtree(%q)) succeeded, want error", bad)
			}
			if !strings.Contains(bad, "<?xml") {
				if _, err := c14n.CanonicalizeDocument(c14n.Options{Version: c14n.V10}, ed); err == nil {
					t.Errorf("CanonicalizeDocument(FromEtree(%q)) succeeded, want error", bad)
				}
			}
		}
	}

	// Non-initial BOM token in FromEtree must also fail closed.
	edNonInitial := etree.NewDocument()
	edNonInitial.CreateComment("leading")
	edNonInitial.CreateText("\xEF\xBB\xBF")
	edNonInitial.CreateElement("doc")
	if _, err := c14n.CanonicalizeDocument(c14n.Options{Version: c14n.V10}, edNonInitial); err == nil {
		t.Error("CanonicalizeDocument accepted BOM after a leading comment")
	}
	if err := checkVerificationDocument(edNonInitial); err == nil {
		t.Error("checkVerificationDocument accepted BOM after a leading comment")
	}
}

// TestSignatureExclusionOnSignatureSubtreesAndCanonicalizationOnlyBindings verifies:
//   - same-document #id references targeting <ds:Signature> or elements inside <ds:Signature> with
//     signature-excluding transforms digest empty octets, set ValidatedReference.Element = nil, and
//     are excluded from DataReferences();
//   - SignedProperties and CountersignedSignature references require canonicalization-only
//     transforms and non-empty DigestInput.
func TestSignatureExclusionOnSignatureSubtreesAndCanonicalizationOnlyBindings(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	roots := rootsOf(ca)

	t.Run("reference_to_signature_itself_with_enveloped_transform", func(t *testing.T) {
		doc := parseDoc(t, `<Invoice><Amount>42</Amount></Invoice>`)
		s := &Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}}
		sigEl, err := s.Sign(doc, &Request{
			Id:     "sig-self",
			Parent: doc.Root(),
			References: []RefSpec{
				{URI: "", Transforms: []TransformSpec{{Algorithm: AlgEnvelopedSignature}, {Algorithm: AlgExcC14N}}},
				{URI: "#sig-self", Transforms: []TransformSpec{{Algorithm: AlgEnvelopedSignature}, {Algorithm: AlgExcC14N}}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		res, err := (&Verifier{Roots: roots}).Verify(doc, sigEl)
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if len(res.References) != 2 {
			t.Fatalf("References = %d, want 2", len(res.References))
		}
		sigRef := res.References[1]
		if len(sigRef.DigestInput) != 0 {
			t.Fatalf("DigestInput for #sig-self with enveloped transform = %q, want empty", sigRef.DigestInput)
		}
		if sigRef.Element != nil {
			t.Fatalf("Element for empty-DigestInput #sig-self must be nil, got <%s>", sigRef.Element.Tag())
		}
		dataRefs := res.DataReferences()
		if len(dataRefs) != 1 || dataRefs[0].Reference.URI != "" {
			t.Fatalf("DataReferences = %d, want only the whole-document payload reference", len(dataRefs))
		}
	})

	t.Run("reference_to_element_inside_signature_with_xpath_and_filter2_and_base64", func(t *testing.T) {
		pol := FacturaePolicy(false)
		pol.Transform[AlgBase64] = true
		v := &Verifier{Roots: roots, Policy: pol}

		doc := parseDoc(t, `<Invoice><Amount>99</Amount></Invoice>`)
		innerObj := etree.NewElement("Payload")
		innerObj.CreateAttr(attrID, "inner-payload")
		innerObj.SetText(base64.StdEncoding.EncodeToString([]byte("secret")))

		s := &Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}}
		sigEl, err := s.Sign(doc, &Request{
			Id:      "sig-outer",
			Parent:  doc.Root(),
			Objects: []*Element{FromEtreeElement(innerObj)},
			References: []RefSpec{
				{URI: "", Transforms: []TransformSpec{{Algorithm: AlgEnvelopedSignature}, {Algorithm: AlgExcC14N}}},
				{URI: "#inner-payload", Transforms: []TransformSpec{{Algorithm: AlgEnvelopedSignature}, {Algorithm: AlgExcC14N}}},
				{URI: "#inner-payload", Transforms: []TransformSpec{{Algorithm: AlgEnvelopedSignature}, {Algorithm: AlgBase64}}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		// Replace the second reference's enveloped-signature transform with AutoFirma AlgXPath
		// not(ancestor-or-self::ds:Signature), add a Filter2 subtract reference, and re-sign.
		si := childElem(etreeEl(sigEl), NamespaceDS, elemSignedInfo)
		refs := childElems(si, NamespaceDS, elemReference)
		tsXPath := childElem(refs[1], NamespaceDS, elemTransforms)
		tsXPath.Child = nil
		tsXPath.AddChild(xpathTransformEl("ds", NamespaceDS, "not(ancestor-or-self::ds:Signature)"))
		tsXPath.CreateElement("ds:Transform").CreateAttr(attrAlgorithm, string(AlgExcC14N))

		refF2 := refs[1].Copy()
		si.AddChild(refF2)
		tsF2 := childElem(refF2, NamespaceDS, elemTransforms)
		tsF2.Child = nil
		tsF2.AddChild(filter2TransformEl(string(AlgXPathFilter2), "subtract", "ds", NamespaceDS, "/descendant::ds:Signature"))
		tsF2.CreateElement("ds:Transform").CreateAttr(attrAlgorithm, string(AlgExcC14N))

		// Recompute reference digests and re-sign.
		emptySHA256, _ := digest(AlgSHA256, nil)
		emptyB64 := base64.StdEncoding.EncodeToString(emptySHA256)
		for _, r := range childElems(si, NamespaceDS, elemReference)[1:] {
			childElem(r, NamespaceDS, elemDigestValue).SetText(emptyB64)
		}
		cfg, _ := s.config()
		if err := s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg); err != nil {
			t.Fatal(err)
		}

		res, err := v.Verify(doc, sigEl)
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		for i, vr := range res.References[1:] {
			if len(vr.DigestInput) != 0 {
				t.Fatalf("ref[%d] DigestInput = %q, want empty", i+1, vr.DigestInput)
			}
			if vr.Element != nil {
				t.Fatalf("ref[%d] Element must be nil when DigestInput is empty", i+1)
			}
		}
		if dataRefs := res.DataReferences(); len(dataRefs) != 1 || dataRefs[0].Reference.URI != "" {
			t.Fatalf("DataReferences = %d, want only URI=\"\"", len(dataRefs))
		}
	})

	t.Run("signed_properties_rejects_non_c14n_transforms", func(t *testing.T) {
		pol := FacturaePolicy(false)
		pol.Transform[AlgBase64] = true
		v := &Verifier{Roots: roots, Policy: pol, Now: fixedNow(tNow)}

		for _, tc := range []struct {
			name    string
			buildTx func() *etree.Element
		}{
			{"enveloped_signature", func() *etree.Element {
				tx := etree.NewElement("ds:Transform")
				tx.CreateAttr(attrAlgorithm, string(AlgEnvelopedSignature))
				return tx
			}},
			{"xpath_signature_exclusion", func() *etree.Element {
				return xpathTransformEl("ds", NamespaceDS, "not(ancestor-or-self::ds:Signature)")
			}},
			{"base64", func() *etree.Element {
				tx := etree.NewElement("ds:Transform")
				tx.CreateAttr(attrAlgorithm, string(AlgBase64))
				return tx
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				doc := parseDoc(t, `<Invoice><Amount>10</Amount></Invoice>`)
				s := &Signer{
					Key:   leafKey,
					Certs: []*x509.Certificate{leaf},
					XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0)},
				}
				sigEl, err := s.SignEnveloped(doc, doc.Root())
				if err != nil {
					t.Fatal(err)
				}
				if tc.name == "base64" {
					// Leave only CertDigest/DigestValue as text inside SignedProperties so AlgBase64
					// succeeds at core digest validation and reaches signedPropertiesCoveredOpts.
					sp := xadesChild(findQualifyingProperties(etreeEl(sigEl)), "SignedProperties")
					ssp := xadesChild(sp, "SignedSignatureProperties")
					ssp.RemoveChild(xadesChild(ssp, "SigningTime"))
					certEl := xadesChild(xadesChild(ssp, "SigningCertificateV2"), "Cert")
					certEl.RemoveChild(xadesChild(certEl, "IssuerSerialV2"))
				}
				si := childElem(etreeEl(sigEl), NamespaceDS, elemSignedInfo)
				for _, r := range childElems(si, NamespaceDS, elemReference) {
					if unprefixedAttr(r, attrType) == XAdESSignedPropertiesType {
						ts := childElem(r, NamespaceDS, elemTransforms)
						ts.Child = nil
						ts.AddChild(tc.buildTx())
						if tc.name != "base64" {
							ts.CreateElement("ds:Transform").CreateAttr(attrAlgorithm, string(AlgExcC14N))
						}
						parsedRef, err := parseReference(r)
						if err != nil {
							t.Fatal(err)
						}
						inp, err := referenceDigestInput(parsedRef, etreeDoc(doc), nil)
						if err != nil {
							t.Fatal(err)
						}
						sum, _ := digest(AlgSHA256, inp)
						childElem(r, NamespaceDS, elemDigestValue).SetText(base64.StdEncoding.EncodeToString(sum))
					}
				}
				cfg, _ := s.config()
				if err := s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg); err != nil {
					t.Fatal(err)
				}
				if _, err := v.VerifyXAdES(doc, sigEl); err == nil {
					t.Fatalf("%s: VerifyXAdES accepted SignedProperties reference with non-C14N transform", tc.name)
				}
				if rep := v.Validate(doc, sigEl, ProcessBasic); rep.Indication == Passed || rep.XAdES != nil {
					t.Fatalf("%s: Validate = %s/%s XAdES=%v", tc.name, rep.Indication, rep.SubIndication, rep.XAdES)
				}
			})
		}
	})

	t.Run("countersignature_rejects_non_c14n_transforms", func(t *testing.T) {
		pol := FacturaePolicy(false)
		pol.Transform[AlgBase64] = true
		v := &Verifier{Roots: roots, Policy: pol, Now: fixedNow(tNow)}

		for _, alg := range []AlgorithmID{AlgBase64, AlgXPath} {
			doc := parseDoc(t, `<doc><content>x</content></doc>`)
			parent, err := (&Signer{
				Key:   leafKey,
				Certs: []*x509.Certificate{leaf},
				XAdES: &XAdESProperties{SigningTime: time.Unix(gSts, 0)},
			}).SignEnveloped(doc, doc.Root())
			if err != nil {
				t.Fatal(err)
			}
			counterSigner := &Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}}
			counter, err := counterSigner.CounterSign(doc, parent)
			if err != nil {
				t.Fatal(err)
			}
			si := childElem(etreeEl(counter), NamespaceDS, elemSignedInfo)
			ref := childElem(si, NamespaceDS, elemReference)
			ts := childElem(ref, NamespaceDS, elemTransforms)
			ts.Child = nil
			if alg == AlgBase64 {
				ts.CreateElement("ds:Transform").CreateAttr(attrAlgorithm, string(AlgBase64))
			} else {
				ts.AddChild(xpathTransformEl("ds", NamespaceDS, "not(ancestor-or-self::ds:Signature)"))
				ts.CreateElement("ds:Transform").CreateAttr(attrAlgorithm, string(AlgExcC14N))
			}
			parsedRef, err := parseReference(ref)
			if err != nil {
				t.Fatal(err)
			}
			inp, err := referenceDigestInput(parsedRef, etreeDoc(doc), nil)
			if err != nil {
				t.Fatal(err)
			}
			sum, _ := digest(AlgSHA256, inp)
			childElem(ref, NamespaceDS, elemDigestValue).SetText(base64.StdEncoding.EncodeToString(sum))
			cfg, _ := counterSigner.config()
			if err := counterSigner.signInPlace(etreeDoc(doc), etreeEl(counter), cfg); err != nil {
				t.Fatal(err)
			}
			if _, err := v.VerifyCounterSignature(doc, parent, counter); !errors.Is(err, ErrCounterSignatureBinding) {
				t.Fatalf("alg=%s: VerifyCounterSignature = %v, want ErrCounterSignatureBinding", alg, err)
			}
		}
	})
}

// TestPayloadBytesEnvelopingObjectUsesC14N11 verifies that PayloadBytes canonicalizes the single
// child element of an enveloping ds:Object under Canonical XML 1.1 so xml:id on ds:Object is never
// copied onto the extracted payload element while signed xmlns:* and xml:lang attributes are kept.
func TestPayloadBytesEnvelopingObjectUsesC14N11(t *testing.T) {
	kp := rsaKey(t)
	v := pinnedKey(kp.pub)

	raw := `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">` +
		`<ds:SignedInfo>` +
		`<ds:CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>` +
		`<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>` +
		`<ds:Reference URI="#obj1">` +
		`<ds:Transforms><ds:Transform Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/></ds:Transforms>` +
		`<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>` +
		`<ds:DigestValue></ds:DigestValue>` +
		`</ds:Reference>` +
		`</ds:SignedInfo>` +
		`<ds:SignatureValue></ds:SignatureValue>` +
		`<ds:Object xml:id="obj1" xmlns:fe="urn:facturae" xml:lang="es"><fe:Facturae><Total>10</Total></fe:Facturae></ds:Object>` +
		`</ds:Signature>`
	doc := parseDoc(t, raw)
	si := childElem(etreeEl(doc.Root()), NamespaceDS, elemSignedInfo)
	refEl := childElem(si, NamespaceDS, elemReference)
	parsedRef, err := parseReference(refEl)
	if err != nil {
		t.Fatal(err)
	}
	inp, err := referenceDigestInput(parsedRef, etreeDoc(doc), nil)
	if err != nil {
		t.Fatal(err)
	}
	sum, _ := digest(AlgSHA256, inp)
	childElem(refEl, NamespaceDS, elemDigestValue).SetText(base64.StdEncoding.EncodeToString(sum))
	s := &Signer{Key: kp.priv, Canonicalization: AlgC14N10}
	cfg, _ := s.config()
	if err := s.signInPlace(etreeDoc(doc), etreeEl(doc.Root()), cfg); err != nil {
		t.Fatal(err)
	}

	res, err := v.Verify(doc, doc.Root())
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	payload, err := res.DataReferences()[0].PayloadBytes()
	if err != nil {
		t.Fatalf("PayloadBytes: %v", err)
	}
	if strings.Contains(string(payload), `xml:id=`) {
		t.Fatalf("PayloadBytes copied ds:Object xml:id onto payload element: %s", payload)
	}
	if !strings.Contains(string(payload), `xmlns:fe="urn:facturae"`) || !strings.Contains(string(payload), `xml:lang="es"`) {
		t.Fatalf("PayloadBytes lost inherited signed namespace or xml:lang: %s", payload)
	}
}

// TestSimpleElementTextSkipsCommentsAndRejectsMarkupAcrossReaders verifies that XML comments inside
// simpleType elements are skipped while processing instructions and unexpected child elements fail
// closed rather than silently truncating el.Text().
func TestSimpleElementTextSkipsCommentsAndRejectsMarkupAcrossReaders(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	v := &Verifier{Roots: rootsOf(ca), Now: fixedNow(tNow)}

	// 1. Benign XML comments inside SignatureValue, X509Certificate, SigningTime, and IssuerSerialV2
	// are skipped cleanly and still verify when signed.
	t.Run("benign_comments_skipped", func(t *testing.T) {
		doc := parseDoc(t, `<doc><item>ok</item></doc>`)
		s := &Signer{
			Key:   leafKey,
			Certs: []*x509.Certificate{leaf},
			XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0)},
		}
		sigEl, err := s.SignEnveloped(doc, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		ssp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "SignedProperties"), "SignedSignatureProperties")
		st := xadesChild(ssp, "SigningTime")
		stVal := st.Text()
		st.Child = nil
		st.CreateText(stVal[:10])
		st.CreateComment("mid-date-comment")
		st.CreateText(stVal[10:])

		isV2 := xadesChild(xadesChild(xadesChild(ssp, "SigningCertificateV2"), "Cert"), "IssuerSerialV2")
		isVal := isV2.Text()
		isV2.Child = nil
		isV2.CreateText(isVal[:8])
		isV2.CreateComment("mid-b64-comment")
		isV2.CreateText(isVal[8:])

		// Recompute SignedProperties digest and re-sign.
		si := childElem(etreeEl(sigEl), NamespaceDS, elemSignedInfo)
		for _, r := range childElems(si, NamespaceDS, elemReference) {
			if unprefixedAttr(r, attrType) == XAdESSignedPropertiesType {
				pr, _ := parseReference(r)
				inp, _ := referenceDigestInput(pr, etreeDoc(doc), nil)
				sum, _ := digest(AlgSHA256, inp)
				childElem(r, NamespaceDS, elemDigestValue).SetText(base64.StdEncoding.EncodeToString(sum))
			}
		}
		cfg, _ := s.config()
		if err := s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg); err != nil {
			t.Fatal(err)
		}

		// Also inject a benign comment inside unsigned SignatureValue and X509Certificate.
		sv := childElem(etreeEl(sigEl), NamespaceDS, elemSignatureValue)
		svVal := sv.Text()
		sv.Child = nil
		sv.CreateText(svVal[:12])
		sv.CreateComment("sigval-comment")
		sv.CreateText(svVal[12:])

		xc := childElem(childElem(etreeEl(sigEl), NamespaceDS, elemKeyInfo), NamespaceDS, "X509Data")
		certNode := childElem(xc, NamespaceDS, "X509Certificate")
		certVal := certNode.Text()
		certNode.Child = nil
		certNode.CreateText(certVal[:16])
		certNode.CreateComment("cert-comment")
		certNode.CreateText(certVal[16:])

		if _, err := v.VerifyXAdES(doc, sigEl); err != nil {
			t.Fatalf("VerifyXAdES rejected benign XML comments in simpleType elements: %v", err)
		}
	})

	// 2. Processing instructions (<?pi x?>) or child elements inside simpleType readers MUST fail closed.
	for _, tc := range []struct {
		name   string
		v1Cert bool
		mutate func(t *testing.T, doc *Document, sigEl *Element, s *Signer)
	}{
		{"pi_in_signature_value", false, func(t *testing.T, _ *Document, sigEl *Element, _ *Signer) {
			sv := childElem(etreeEl(sigEl), NamespaceDS, elemSignatureValue)
			sv.CreateProcInst("pi", "trunc")
			sv.CreateText("TRAILING")
		}},
		{"pi_in_digest_value", false, func(t *testing.T, _ *Document, sigEl *Element, _ *Signer) {
			si := childElem(etreeEl(sigEl), NamespaceDS, elemSignedInfo)
			dv := childElem(childElem(si, NamespaceDS, elemReference), NamespaceDS, elemDigestValue)
			dv.CreateProcInst("pi", "trunc")
		}},
		{"pi_in_x509_certificate", false, func(t *testing.T, _ *Document, sigEl *Element, _ *Signer) {
			xc := childElem(childElem(etreeEl(sigEl), NamespaceDS, elemKeyInfo), NamespaceDS, "X509Data")
			certNode := childElem(xc, NamespaceDS, "X509Certificate")
			certNode.CreateProcInst("pi", "trunc")
		}},
		{"pi_in_signing_time", false, func(t *testing.T, doc *Document, sigEl *Element, s *Signer) {
			ssp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "SignedProperties"), "SignedSignatureProperties")
			st := xadesChild(ssp, "SigningTime")
			st.CreateProcInst("pi", "trunc")
			st.CreateText("garbage")
			si := childElem(etreeEl(sigEl), NamespaceDS, elemSignedInfo)
			for _, r := range childElems(si, NamespaceDS, elemReference) {
				if unprefixedAttr(r, attrType) == XAdESSignedPropertiesType {
					pr, _ := parseReference(r)
					inp, _ := referenceDigestInput(pr, etreeDoc(doc), nil)
					sum, _ := digest(AlgSHA256, inp)
					childElem(r, NamespaceDS, elemDigestValue).SetText(base64.StdEncoding.EncodeToString(sum))
				}
			}
			cfg, _ := s.config()
			_ = s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg)
		}},
		{"pi_in_issuer_serial_v2", false, func(t *testing.T, doc *Document, sigEl *Element, s *Signer) {
			ssp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "SignedProperties"), "SignedSignatureProperties")
			isV2 := xadesChild(xadesChild(xadesChild(ssp, "SigningCertificateV2"), "Cert"), "IssuerSerialV2")
			isV2.CreateProcInst("pi", "trunc")
			si := childElem(etreeEl(sigEl), NamespaceDS, elemSignedInfo)
			for _, r := range childElems(si, NamespaceDS, elemReference) {
				if unprefixedAttr(r, attrType) == XAdESSignedPropertiesType {
					pr, _ := parseReference(r)
					inp, _ := referenceDigestInput(pr, etreeDoc(doc), nil)
					sum, _ := digest(AlgSHA256, inp)
					childElem(r, NamespaceDS, elemDigestValue).SetText(base64.StdEncoding.EncodeToString(sum))
				}
			}
			cfg, _ := s.config()
			_ = s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg)
		}},
		{"pi_in_v1_serial_number", true, func(t *testing.T, doc *Document, sigEl *Element, s *Signer) {
			ssp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "SignedProperties"), "SignedSignatureProperties")
			is := xadesChild(xadesChild(xadesChild(ssp, "SigningCertificate"), "Cert"), "IssuerSerial")
			sn := childElem(is, NamespaceDS, "X509SerialNumber")
			sn.CreateProcInst("pi", "trunc")
			sn.CreateText("999")
			si := childElem(etreeEl(sigEl), NamespaceDS, elemSignedInfo)
			for _, r := range childElems(si, NamespaceDS, elemReference) {
				if unprefixedAttr(r, attrType) == XAdESSignedPropertiesType {
					pr, _ := parseReference(r)
					inp, _ := referenceDigestInput(pr, etreeDoc(doc), nil)
					sum, _ := digest(AlgSHA256, inp)
					childElem(r, NamespaceDS, elemDigestValue).SetText(base64.StdEncoding.EncodeToString(sum))
				}
			}
			cfg, _ := s.config()
			_ = s.signInPlace(etreeDoc(doc), etreeEl(sigEl), cfg)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := parseDoc(t, `<doc><item>pi</item></doc>`)
			s := &Signer{
				Key:   leafKey,
				Certs: []*x509.Certificate{leaf},
				XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0), SigningCertificateV1: tc.v1Cert},
			}
			sigEl, err := s.SignEnveloped(doc, doc.Root())
			if err != nil {
				t.Fatal(err)
			}
			tc.mutate(t, doc, sigEl, s)
			if _, err := v.VerifyXAdES(doc, sigEl); err == nil {
				t.Fatalf("%s: VerifyXAdES accepted processing instruction inside simpleType element", tc.name)
			}
		})
	}
}
