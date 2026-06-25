package xmldsig

import (
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/beevik/etree"
)

// xvcovNSBind attaches el under a root that binds the ds/xades(/xadesv141) prefixes, so el's prefixed
// children resolve to their namespaces (matching how a timestamp element resolves inside a real
// QualifyingProperties). It returns el for chaining.
func xvcovNSBind(el *etree.Element) *etree.Element {
	root := etree.NewElement("xvcovRoot")
	root.CreateAttr("xmlns:ds", NamespaceDS)
	root.CreateAttr("xmlns:xades", NamespaceXAdES)
	root.CreateAttr("xmlns:xadesv141", NamespaceXAdES141)
	root.AddChild(el)
	return el
}

// xvcovBuildSP parses a ds:SignedProperties XML fragment (with the ds/xades namespaces bound) and
// returns its root element, for unit-testing checkSigningCertificateBinding's structural guards in
// isolation. The fragment is wrapped so the namespace prefixes resolve.
func xvcovBuildSP(t *testing.T, inner string) *etree.Element {
	t.Helper()
	src := `<xades:SignedProperties xmlns:ds="` + NamespaceDS + `" xmlns:xades="` + NamespaceXAdES + `">` +
		inner + `</xades:SignedProperties>`
	doc := etree.NewDocument()
	if err := doc.ReadFromString(src); err != nil {
		t.Fatalf("parse SignedProperties fragment: %v", err)
	}
	return doc.Root()
}

// xvcovCertDigestXML renders a SignedSignatureProperties carrying a SigningCertificate/Cert/CertDigest
// using the given digest method and (base64) digest value.
func xvcovCertDigestXML(method AlgorithmID, b64Value string) string {
	return `<xades:SignedSignatureProperties><xades:SigningCertificate><xades:Cert><xades:CertDigest>` +
		`<ds:DigestMethod Algorithm="` + string(method) + `"/>` +
		`<ds:DigestValue>` + b64Value + `</ds:DigestValue>` +
		`</xades:CertDigest></xades:Cert></xades:SigningCertificate></xades:SignedSignatureProperties>`
}

// TestXvcovCheckSigningCertBindingStructuralGuards drives every rejection branch of
// checkSigningCertificateBinding that lies before the digest comparison: each malformed/absent element
// must be rejected (never accepted, never panic). The happy path and the digest-mismatch path are
// already covered by TestXAdESSigningCertBindingDetectsCertSwap.
func TestXvcovCheckSigningCertBindingStructuralGuards(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, _ := testLeaf(t, ca, caKey)
	policy := DefaultPolicy()

	// The correct SHA-256 digest of the leaf, base64-encoded — used so a case isolates a single defect.
	goodSum, err := digest(AlgSHA256, leaf.Raw)
	if err != nil {
		t.Fatal(err)
	}
	goodB64 := base64.StdEncoding.EncodeToString(goodSum)

	cases := []struct {
		name    string
		inner   string
		wantErr error // nil => match by non-nil error only
	}{
		{
			name:  "no SignedSignatureProperties",
			inner: `<xades:SignedDataObjectProperties/>`,
		},
		{
			name:  "no SigningCertificate",
			inner: `<xades:SignedSignatureProperties><xades:SigningTime>2026-01-01T00:00:00Z</xades:SigningTime></xades:SignedSignatureProperties>`,
		},
		{
			name:  "SigningCertificate has no Cert",
			inner: `<xades:SignedSignatureProperties><xades:SigningCertificate/></xades:SignedSignatureProperties>`,
		},
		{
			name:  "Cert has no CertDigest",
			inner: `<xades:SignedSignatureProperties><xades:SigningCertificate><xades:Cert/></xades:SigningCertificate></xades:SignedSignatureProperties>`,
		},
		{
			name:  "CertDigest missing DigestMethod",
			inner: `<xades:SignedSignatureProperties><xades:SigningCertificate><xades:Cert><xades:CertDigest><ds:DigestValue>` + goodB64 + `</ds:DigestValue></xades:CertDigest></xades:Cert></xades:SigningCertificate></xades:SignedSignatureProperties>`,
		},
		{
			name:  "CertDigest missing DigestValue",
			inner: `<xades:SignedSignatureProperties><xades:SigningCertificate><xades:Cert><xades:CertDigest><ds:DigestMethod Algorithm="` + string(AlgSHA256) + `"/></xades:CertDigest></xades:Cert></xades:SigningCertificate></xades:SignedSignatureProperties>`,
		},
		{
			name:    "CertDigest value not base64",
			inner:   xvcovCertDigestXML(AlgSHA256, "!!!not-base64!!!"),
			wantErr: nil,
		},
		{
			name:    "weak (SHA-1) CertDigest method rejected by policy",
			inner:   xvcovCertDigestXML(AlgSHA1, goodB64),
			wantErr: ErrAlgorithmNotAllowed,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sp := xvcovBuildSP(t, tc.inner)
			err := checkSigningCertificateBinding(sp, leaf, policy)
			if err == nil {
				t.Fatal("expected rejection, got nil error")
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("error = %v, want errors.Is %v", err, tc.wantErr)
			}
		})
	}
}

// TestXvcovCheckSigningCertBindingNilCert covers the cert==nil guard: XAdES verification refuses to
// bind without an established signing certificate (fail-closed).
func TestXvcovCheckSigningCertBindingNilCert(t *testing.T) {
	sp := xvcovBuildSP(t, xvcovCertDigestXML(AlgSHA256, ""))
	if err := checkSigningCertificateBinding(sp, nil, DefaultPolicy()); err == nil {
		t.Error("checkSigningCertificateBinding accepted a nil signing certificate")
	}
}

// TestXvcovCheckSigningCertBindingV2Selected confirms the SigningCertificateV2 branch is taken when the
// V1 SigningCertificate is absent: a valid V2 digest over the leaf must bind.
func TestXvcovCheckSigningCertBindingV2Selected(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, _ := testLeaf(t, ca, caKey)
	sum, err := digest(AlgSHA256, leaf.Raw)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString(sum)
	inner := `<xades:SignedSignatureProperties><xades:SigningCertificateV2><xades:Cert><xades:CertDigest>` +
		`<ds:DigestMethod Algorithm="` + string(AlgSHA256) + `"/>` +
		`<ds:DigestValue>` + b64 + `</ds:DigestValue>` +
		`</xades:CertDigest></xades:Cert></xades:SigningCertificateV2></xades:SignedSignatureProperties>`
	sp := xvcovBuildSP(t, inner)
	if err := checkSigningCertificateBinding(sp, leaf, DefaultPolicy()); err != nil {
		t.Errorf("valid SigningCertificateV2 binding rejected: %v", err)
	}
	// Sanity: a V2 digest over the WRONG bytes must be rejected (the comparison is load-bearing).
	wrong := `<xades:SignedSignatureProperties><xades:SigningCertificateV2><xades:Cert><xades:CertDigest>` +
		`<ds:DigestMethod Algorithm="` + string(AlgSHA256) + `"/>` +
		`<ds:DigestValue>` + base64.StdEncoding.EncodeToString([]byte("wrong-digest-wrong-digest-wrong0")) + `</ds:DigestValue>` +
		`</xades:CertDigest></xades:Cert></xades:SigningCertificateV2></xades:SignedSignatureProperties>`
	if err := checkSigningCertificateBinding(xvcovBuildSP(t, wrong), leaf, DefaultPolicy()); err == nil {
		t.Error("checkSigningCertificateBinding accepted a SigningCertificateV2 digest over the wrong bytes")
	}
}

// xvcovParsedSig signs a BES enveloped document and returns the parsed Result + doc, for driving the
// data-object-timestamp helpers directly.
func xvcovParsedSig(t *testing.T) (*Result, *etree.Document, *x509.CertPool) {
	t.Helper()
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).
		SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	roots := rootsOf(ca)
	res, err := (&Verifier{Roots: roots}).Verify(doc, sigEl)
	if err != nil {
		t.Fatalf("core verify: %v", err)
	}
	return res, etreeDoc(doc), roots
}

// TestXvcovVerifyDataObjectTimeStampInputError covers verifyDataObjectTimeStamp's first error branch:
// dataObjectsTimeStampInput fails (here, includeIDs that match no reference => "covers no references"),
// so the function must propagate the error rather than validate an empty imprint.
func TestXvcovVerifyDataObjectTimeStampInputError(t *testing.T) {
	res, doc, _ := xvcovParsedSig(t)
	tsa := newTestTSA(t)
	v := &Verifier{TSARoots: tsa.roots}
	// Build a token that would validate the FULL (all-references) imprint, so the only reason this
	// call fails is the input-assembly error — isolating verifyDataObjectTimeStamp's first branch
	// from the token-validation branch (a token-swallow mutation would surface a different error).
	fullInput, err := dataObjectsTimeStampInput(doc, res.Signature, defaultIDAttrs, nil)
	if err != nil {
		t.Fatal(err)
	}
	token, err := tsa.Timestamp(t.Context(), fullInput, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	tsEl := xvcovNSBind(buildXAdESTimeStamp("IndividualDataObjectsTimeStamp", nil, AlgC14N10, token))
	// No reference carries the id "nope", so dataObjectsTimeStampInput covers nothing and errors with
	// the distinctive "covers no references" message (NOT a data-object timestamp wrap).
	_, err = v.verifyDataObjectTimeStamp(doc, res, tsEl, map[string]bool{"nope": true}, timestampValidationMaterial{})
	if err == nil {
		t.Fatal("verifyDataObjectTimeStamp accepted a timestamp covering no references")
	}
	if !strings.Contains(err.Error(), "covers no references") {
		t.Errorf("error = %v, want the input-assembly 'covers no references' error", err)
	}
}

// TestXvcovVerifyDataObjectTimeStampTokenError covers verifyDataObjectTimeStamp's second error branch:
// the imprint input is valid (covers the one data-object reference) but the EncapsulatedTimeStamp token
// is malformed, so verifyTimeStampToken fails and the error is wrapped as a data-object timestamp error.
func TestXvcovVerifyDataObjectTimeStampTokenError(t *testing.T) {
	res, doc, _ := xvcovParsedSig(t)
	v := &Verifier{}
	// AllDataObjectsTimeStamp (includeIDs nil) => covers the non-SignedProperties reference; valid input.
	tsEl := xvcovNSBind(buildXAdESTimeStamp("AllDataObjectsTimeStamp", nil, AlgC14N10,
		[]byte("not a real RFC 3161 token")))
	_, err := v.verifyDataObjectTimeStamp(doc, res, tsEl, nil, timestampValidationMaterial{})
	if err == nil {
		t.Fatal("verifyDataObjectTimeStamp accepted a malformed timestamp token")
	}
}

// TestXvcovTimeStampIncludeIDs covers timeStampIncludeIDs's two error branches: an Include URI that is
// not a same-document #id reference (objectReferenceTarget error), and an IndividualDataObjectsTimeStamp
// carrying no Include at all (every individual timestamp must scope at least one reference).
func TestXvcovTimeStampIncludeIDs(t *testing.T) {
	t.Run("bad Include URI", func(t *testing.T) {
		tsEl := etree.NewElement("xades:IndividualDataObjectsTimeStamp")
		tsEl.CreateAttr("xmlns:xades", NamespaceXAdES)
		inc := tsEl.CreateElement("xades:Include")
		inc.CreateAttr(attrURI, "http://example.com/not-same-doc") // no leading '#'
		if _, err := timeStampIncludeIDs(tsEl); err == nil {
			t.Error("timeStampIncludeIDs accepted a non-#id Include URI")
		}
	})

	t.Run("no Include", func(t *testing.T) {
		tsEl := etree.NewElement("xades:IndividualDataObjectsTimeStamp")
		tsEl.CreateAttr("xmlns:xades", NamespaceXAdES)
		if _, err := timeStampIncludeIDs(tsEl); err == nil {
			t.Error("timeStampIncludeIDs accepted an IndividualDataObjectsTimeStamp with no Include")
		}
	})

	t.Run("valid Include", func(t *testing.T) {
		tsEl := etree.NewElement("xades:IndividualDataObjectsTimeStamp")
		tsEl.CreateAttr("xmlns:xades", NamespaceXAdES)
		tsEl.CreateElement("xades:Include").CreateAttr(attrURI, "#ref1")
		ids, err := timeStampIncludeIDs(tsEl)
		if err != nil {
			t.Fatalf("valid Include rejected: %v", err)
		}
		if !ids["ref1"] {
			t.Errorf("Include #ref1 not recorded; got %v", ids)
		}
	})
}

// TestXvcovSigAndRefsTimeStampInputSignatureValueError covers sigAndRefsTimeStampInput's first error
// branch: signatureTimeStampInput fails when the signature has no ds:SignatureValue element, so input
// assembly must abort rather than build an imprint over an absent SignatureValue.
func TestXvcovSigAndRefsTimeStampInputSignatureValueError(t *testing.T) {
	doc := parseDoc(t, `<doc/>`)
	usp := etree.NewElement("xades:UnsignedSignatureProperties")
	usp.CreateAttr("xmlns:xades", NamespaceXAdES)
	// &Signature{} has a nil SigValueEl.
	_, err := sigAndRefsTimeStampInput(etreeDoc(doc), &Signature{}, usp, nil, AlgC14N10, nil, sigAndRefsCovered, defaultIDAttrs)
	if err == nil {
		t.Fatal("sigAndRefsTimeStampInput accepted a signature with no SignatureValue element")
	}
}

// TestXvcovSigAndRefsTimeStampInputCollectError covers sigAndRefsTimeStampInput's second error branch:
// the SignatureValue is present (so the first step succeeds) but collectTimestampedProps fails because
// the X-timestamp carries a malformed Include URI. The assembly must propagate that error.
func TestXvcovSigAndRefsTimeStampInputCollectError(t *testing.T) {
	tsa := newTestTSA(t)
	doc, sigEl, _ := buildCTSignature(t, tsa)
	sig, err := ParseSignature(sigEl)
	if err != nil {
		t.Fatal(err)
	}
	usp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "UnsignedProperties"), "UnsignedSignatureProperties")

	// A SigAndRefsTimeStamp whose Include URI is not a same-document #id reference: the distributed
	// collection path (collectTimestampedProps) errors on objectReferenceTarget.
	ts := etree.NewElement("xades:SigAndRefsTimeStamp")
	inc := ts.CreateElement("xades:Include")
	inc.CreateAttr(attrURI, "not-a-fragment")
	usp.AddChild(ts)

	_, err = sigAndRefsTimeStampInput(etreeDoc(doc), sig, usp, ts, AlgC14N10, nil, sigAndRefsCovered, defaultIDAttrs)
	if err == nil {
		t.Fatal("sigAndRefsTimeStampInput accepted a malformed X-timestamp Include URI")
	}
}

// TestXvcovCollectTimestampedPropsIncludeErrors covers collectTimestampedProps's Include-driven
// (distributed) error branches: a non-#id Include URI, and an Include #id that resolves to no element.
func TestXvcovCollectTimestampedPropsIncludeErrors(t *testing.T) {
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	usp := etree.NewElement("xades:UnsignedSignatureProperties")
	usp.CreateAttr("xmlns:xades", NamespaceXAdES)

	t.Run("bad Include URI", func(t *testing.T) {
		ts := xvcovNSBind(etree.NewElement("xades:SigAndRefsTimeStamp"))
		ts.CreateElement("xades:Include").CreateAttr(attrURI, "no-hash")
		_, err := collectTimestampedProps(etreeDoc(doc), usp, ts, AlgC14N10, nil, sigAndRefsCovered, defaultIDAttrs)
		if err == nil {
			t.Fatal("collectTimestampedProps accepted a non-#id Include URI")
		}
		// Distinguish the objectReferenceTarget branch from the later resolve branch (swallowing the
		// first guard would surface a "resolves to no element" error instead).
		if !strings.Contains(err.Error(), "is not a same-document") {
			t.Errorf("error = %v, want the objectReferenceTarget rejection", err)
		}
	})

	t.Run("Include resolves to no element", func(t *testing.T) {
		ts := xvcovNSBind(etree.NewElement("xades:SigAndRefsTimeStamp"))
		// Well-formed #id, but nothing in the document carries that Id.
		ts.CreateElement("xades:Include").CreateAttr(attrURI, "#missing")
		_, err := collectTimestampedProps(etreeDoc(doc), usp, ts, AlgC14N10, nil, sigAndRefsCovered, defaultIDAttrs)
		if err == nil {
			t.Fatal("collectTimestampedProps accepted an Include that resolves to no element")
		}
		if !strings.Contains(err.Error(), "resolves to no element") {
			t.Errorf("error = %v, want the no-element rejection", err)
		}
	})
}

// TestXvcovCollectTimestampedPropsIncludeResolves confirms the distributed Include path's success leg:
// an Include #id pointing at a real covered property canonicalizes that property's octets.
func TestXvcovCollectTimestampedPropsIncludeResolves(t *testing.T) {
	tsa := newTestTSA(t)
	doc, sigEl, _ := buildCTSignature(t, tsa)
	usp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "UnsignedProperties"), "UnsignedSignatureProperties")
	crr := xadesChild(usp, "CompleteRevocationRefs")
	if crr == nil {
		t.Fatal("expected CompleteRevocationRefs in the C signature")
	}
	crr.CreateAttr(attrID, "xvcovCrr")

	ts := etree.NewElement("xades:SigAndRefsTimeStamp")
	ts.CreateElement("xades:Include").CreateAttr(attrURI, "#xvcovCrr")
	usp.AddChild(ts)

	out, err := collectTimestampedProps(etreeDoc(doc), usp, ts, AlgC14N10, nil, sigAndRefsCovered, defaultIDAttrs)
	if err != nil {
		t.Fatalf("collectTimestampedProps with a resolvable Include: %v", err)
	}
	if len(out) == 0 {
		t.Error("collectTimestampedProps returned no octets for a resolvable Include")
	}
}

// TestXvcovVerifyDataObjectTimeStampHappy is a positive control: a real AllDataObjectsTimeStamp token
// validates, so the input-assembly and token-validation success legs are exercised end-to-end alongside
// the error tests above.
func TestXvcovVerifyDataObjectTimeStampHappy(t *testing.T) {
	res, doc, _ := xvcovParsedSig(t)
	tsa := newTestTSA(t)
	v := &Verifier{TSARoots: tsa.roots}
	input, err := dataObjectsTimeStampInput(doc, res.Signature, defaultIDAttrs, nil)
	if err != nil {
		t.Fatal(err)
	}
	token, err := tsa.Timestamp(t.Context(), input, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	tsEl := xvcovNSBind(buildXAdESTimeStamp("AllDataObjectsTimeStamp", nil, AlgC14N10, token))
	info, err := v.verifyDataObjectTimeStamp(doc, res, tsEl, nil, timestampValidationMaterial{})
	if err != nil {
		t.Fatalf("valid data-object timestamp rejected: %v", err)
	}
	if info == nil {
		t.Fatal("verifyDataObjectTimeStamp returned nil info on success")
	}
}
