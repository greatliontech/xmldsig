package xmldsig

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"golang.org/x/crypto/ocsp"
)

// Edge/error-path coverage for the B-LT / B-LTA value- and validation-data parsers and builders
// (xades_lt.go, xades_lta.go). The happy paths round-trip in xades_lt_test.go / xades_lta_test.go;
// here we drive the rejection branches: malformed embedded DER, absent/dangling elements, and the
// extendLTA precondition guards. Reuses ltSigner, ltaSigner, nsWrap, testCRL, testOCSP, rootsOf and
// the package's xadesChild/decodeBase64 helpers.

// xlcovWrapV141 binds the xades, ds AND xadesv141 prefixes on el (nsWrap only binds "xades141"),
// so a hand-built xadesv141:TimeStampValidationData resolves to NamespaceXAdES141 under
// xadesChildren. Returns el.
func xlcovWrapV141(el *etree.Element) *etree.Element {
	root := etree.NewDocument().CreateElement("w")
	root.CreateAttr("xmlns:xades", NamespaceXAdES)
	root.CreateAttr("xmlns:xadesv141", NamespaceXAdES141)
	root.CreateAttr("xmlns:ds", NamespaceDS)
	root.AddChild(el)
	return el
}

// xlcovRevocationValues hand-builds a namespace-bound xades:RevocationValues carrying one
// EncapsulatedCRLValue and one EncapsulatedOCSPValue with caller-chosen base64 text, so the
// well-formedness branches of parseEncapsulatedRevocation can be exercised in isolation.
func xlcovRevocationValues(crlText, ocspText string) *etree.Element {
	rv := nsWrap(etree.NewElement("xades:RevocationValues"))
	if crlText != "" {
		cv := rv.CreateElement("xades:CRLValues")
		cv.CreateElement("xades:EncapsulatedCRLValue").SetText(crlText)
	}
	if ocspText != "" {
		ov := rv.CreateElement("xades:OCSPValues")
		ov.CreateElement("xades:EncapsulatedOCSPValue").SetText(ocspText)
	}
	return rv
}

// TestXlcovParseEncapsulatedRevocationRejectsMalformed covers parseEncapsulatedRevocation's four
// reject branches (xades_lt.go:144): a CRL/OCSP value whose base64 is undecodable, or whose decoded
// bytes are not a DER object of the declared type (INV-XADES-VALUE-WELLFORMED). A surviving value
// here would let a verifier accept revocation material that is not actually a CRL/OCSP response.
func TestXlcovParseEncapsulatedRevocationRejectsMalformed(t *testing.T) {
	ca, caKey := testCA(t)
	goodCRL := base64.StdEncoding.EncodeToString(testCRL(t, ca, caKey))
	goodOCSP := base64.StdEncoding.EncodeToString(testOCSP(t, ca, caKey, ca.SerialNumber))
	derNotCRL := base64.StdEncoding.EncodeToString([]byte("not a crl"))
	derNotOCSP := base64.StdEncoding.EncodeToString([]byte("not an ocsp"))

	cases := []struct {
		name     string
		crl      string
		ocsp     string
		wantText string // substring expected in the error
	}{
		{"crl bad base64", "!!! not base64 !!!", "", "EncapsulatedCRLValue"},
		{"crl not der", derNotCRL, "", "EncapsulatedCRLValue"},
		{"ocsp bad base64", goodCRL, "!!! not base64 !!!", "EncapsulatedOCSPValue"},
		{"ocsp not der", goodCRL, derNotOCSP, "EncapsulatedOCSPValue"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rv := xlcovRevocationValues(tc.crl, tc.ocsp)
			crls, ocsps, err := parseEncapsulatedRevocation(rv)
			if err == nil {
				t.Fatalf("malformed revocation value must be rejected; got crls=%v ocsps=%v", crls, ocsps)
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("error %q should mention %q", err, tc.wantText)
			}
		})
	}

	// Sanity: a fully well-formed RevocationValues parses (so the cases above fail on the value, not
	// on the element shape).
	if _, _, err := parseEncapsulatedRevocation(xlcovRevocationValues(goodCRL, goodOCSP)); err != nil {
		t.Fatalf("well-formed RevocationValues must parse: %v", err)
	}
}

// TestXlcovValidateRefValueConsistencyMismatch covers validateRefValueConsistency's matched-but-
// mismatched-digest reject branches (xades_lt.go:193): a CompleteCertificateRefs / CRLRef / OCSPRef
// that matches an embedded value by identity but whose digest disagrees must be rejected
// (INV-XADES-REF-VALUE-MATCH). Built end-to-end so the matchers see real identifiers.
func TestXlcovValidateRefValueConsistencyMismatch(t *testing.T) {
	build := func() (*etree.Document, *etree.Element, *x509.CertPool) {
		doc, sigEl, roots, ca, crlDER, ocspDER, _ := ltSigner(t)
		c := []*x509.Certificate{ca}
		cr := [][]byte{crlDER}
		o := [][]byte{ocspDER}
		if err := Extend(doc, sigEl, LevelC, ExtendOptions{CompleteRefs: &CompleteRefs{Certificates: c, CRLs: cr, OCSPResponses: o}}); err != nil {
			t.Fatal(err)
		}
		if err := Extend(doc, sigEl, LevelLT, ExtendOptions{ValidationData: &ValidationData{Certificates: c, CRLs: cr, OCSPResponses: o}}); err != nil {
			t.Fatal(err)
		}
		return doc, sigEl, roots
	}

	// Baseline: consistent refs+values verify (so a mismatch below is the only thing rejected).
	doc, sigEl, roots := build()
	out, err := (&Verifier{Roots: roots}).VerifyXAdES(doc, sigEl)
	if err != nil {
		t.Fatalf("consistent refs+values should verify: %v", err)
	}
	if err := validateRefValueConsistency(out); err != nil {
		t.Fatalf("direct validateRefValueConsistency on consistent data: %v", err)
	}

	cases := []struct {
		name   string
		locate func(usp *etree.Element) *etree.Element
		want   string
	}{
		{"cert", func(usp *etree.Element) *etree.Element {
			cert := xadesChild(xadesChild(xadesChild(usp, "CompleteCertificateRefs"), "CertRefs"), "Cert")
			return xadesChild(cert, "CertDigest")
		}, "certificate"},
		{"crl", func(usp *etree.Element) *etree.Element {
			ref := xadesChild(xadesChild(xadesChild(usp, "CompleteRevocationRefs"), "CRLRefs"), "CRLRef")
			return xadesChild(ref, "DigestAlgAndValue")
		}, "CRLRef"},
		{"ocsp", func(usp *etree.Element) *etree.Element {
			ref := xadesChild(xadesChild(xadesChild(usp, "CompleteRevocationRefs"), "OCSPRefs"), "OCSPRef")
			return xadesChild(ref, "DigestAlgAndValue")
		}, "OCSPRef"},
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
				t.Errorf("a matched %s ref whose digest disagrees with the embedded value must be rejected", tc.name)
			}
		})
	}
}

// TestXlcovValidateRefValueConsistencySkips covers the "no confident match / nothing to check"
// continue branches of validateRefValueConsistency (xades_lt.go:200, 209, 215, 224): a reference
// that matches NO embedded value, and a revocation ref with no DigestValue, must be skipped (not
// rejected) — the function is conservative to avoid false rejections of foreign-formatted refs.
// These are constructed directly on an XAdESResult so the non-matching path is isolated.
func TestXlcovValidateRefValueConsistencySkips(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, _ := testLeaf(t, ca, caKey)
	crlDER := testCRL(t, ca, caKey)
	ocspDER := testOCSP(t, ca, caKey, leaf.SerialNumber)
	crl, err := x509.ParseRevocationList(crlDER)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := ocsp.ParseResponse(ocspDER, nil)
	if err != nil {
		t.Fatal(err)
	}

	// A cert ref carrying a real (matchable) identifier for `leaf`, but the only embedded cert is the
	// unrelated `ca`: identity does not match → certRefMatchesCert returns false → skip (xades_lt:200).
	certRef, err := buildCert(leaf, AlgSHA256, false)
	if err != nil {
		t.Fatal(err)
	}
	nsWrap(certRef)
	cr := &CertificateRef{El: certRef, DigestMethod: AlgSHA256, DigestValue: []byte("ignored-because-no-match")}

	// A CRL ref with a real DigestValue but a CRLIdentifier that does not match the embedded CRL
	// (wrong Number) → crlRefMatchesCRL false → skip (xades_lt:215).
	crlRef, err := buildCRLRef(crlDER, AlgSHA256)
	if err != nil {
		t.Fatal(err)
	}
	nsWrap(crlRef)
	xadesChild(xadesChild(crlRef, "CRLIdentifier"), "Number").SetText("999999")
	crlR := &RevocationRef{El: crlRef, Kind: "CRL", DigestMethod: AlgSHA256, DigestValue: []byte("nope")}

	// An OCSP ref with a DigestValue but a mismatching ProducedAt → ocspRefMatchesResponse false →
	// skip (xades_lt:224).
	ocspRef, err := buildOCSPRef(ocspDER, AlgSHA256)
	if err != nil {
		t.Fatal(err)
	}
	nsWrap(ocspRef)
	xadesChild(xadesChild(ocspRef, "OCSPIdentifier"), "ProducedAt").SetText("2099-01-01T00:00:00Z")
	ocspR := &RevocationRef{El: ocspRef, Kind: "OCSP", DigestMethod: AlgSHA256, DigestValue: []byte("nope")}

	// A revocation ref with no DigestValue at all → "nothing to check" continue (xades_lt:209). It
	// even matches an embedded value, so only the nil-DigestValue guard keeps it from being checked.
	crlRefMatch, err := buildCRLRef(crlDER, AlgSHA256)
	if err != nil {
		t.Fatal(err)
	}
	nsWrap(crlRefMatch)
	noDigest := &RevocationRef{El: crlRefMatch, Kind: "CRL", DigestMethod: AlgSHA256, DigestValue: nil}

	out := &XAdESResult{
		CertificateRefs:      []*CertificateRef{cr},
		RevocationRefs:       []*RevocationRef{crlR, ocspR, noDigest},
		EmbeddedCertificates: []*x509.Certificate{ca},
		EmbeddedCRLs:         []*x509.RevocationList{crl},
		EmbeddedOCSPs:        []*ocsp.Response{resp},
	}

	if err := validateRefValueConsistency(out); err != nil {
		t.Fatalf("non-matching refs and nil-digest refs must be skipped, not rejected: %v", err)
	}
}

// TestXlcovValidateRefValueConsistencyCertRefError covers the error-return branch when
// certRefMatchesCert itself errors (xades_lt.go:197) — a V2 identifier present but the embedded
// certificate cannot produce an ESS IssuerSerial DER. essIssuerSerialDER fails when the
// certificate's RawIssuer is empty, so a hand-built zero-value certificate triggers it. The error
// must propagate (fail-closed), not be silently swallowed.
func TestXlcovValidateRefValueConsistencyCertRefError(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, _ := testLeaf(t, ca, caKey)
	v2ref, err := buildCert(leaf, AlgSHA256, false) // IssuerSerialV2 form (v1=false)
	if err != nil {
		t.Fatal(err)
	}
	nsWrap(v2ref)
	if xadesChild(v2ref, "IssuerSerialV2") == nil {
		t.Fatal("expected an IssuerSerialV2 child; certRefMatchesCert error path needs the V2 form")
	}
	out := &XAdESResult{
		CertificateRefs:      []*CertificateRef{{El: v2ref, DigestMethod: AlgSHA256, DigestValue: []byte("x")}},
		EmbeddedCertificates: []*x509.Certificate{{}}, // empty RawIssuer ⇒ essIssuerSerialDER errors
	}
	if err := validateRefValueConsistency(out); err == nil {
		t.Error("a certRefMatchesCert error must propagate from validateRefValueConsistency, not be swallowed")
	}
}

// TestXlcovResponderNameUnparsable covers responderName's parse-failure branch (xades_lt.go:320):
// a raw byte slice that is not a DER pkix.RDNSequence must yield "" (so an unmatchable identity is a
// non-match, never a false positive), not a panic.
func TestXlcovResponderNameUnparsable(t *testing.T) {
	if got := responderName([]byte{0xff, 0x00, 0x01, 0x02}); got != "" {
		t.Errorf("responderName of non-DER bytes = %q, want \"\"", got)
	}
	if got := responderName(nil); got != "" {
		t.Errorf("responderName(nil) = %q, want \"\"", got)
	}
	// And a well-formed DER Name (a certificate's RawSubject is a DER RDNSequence) yields a
	// non-empty string — so the empty results above are the reject branch, not a vacuously
	// always-empty function.
	ca, _ := testCA(t)
	if got := responderName(ca.RawSubject); got == "" {
		t.Error("responderName of a well-formed DER RDNSequence must be non-empty")
	}
}

// TestXlcovExtendLTARequiresTSA covers extendLTA's missing-TSA guard (xades_lta.go:29): LevelLTA
// without a TSA client must error and embed nothing.
func TestXlcovExtendLTARequiresTSA(t *testing.T) {
	doc, sigEl, _, _, _, _, _, _ := ltaSigner(t)
	before := len(ltUSP(t, sigEl).ChildElements())
	if err := Extend(doc, sigEl, LevelLTA, ExtendOptions{}); err == nil {
		t.Error("LevelLTA with no TSA must error")
	}
	if after := len(ltUSP(t, sigEl).ChildElements()); after != before {
		t.Errorf("a failed LevelLTA must not mutate the signature (children %d -> %d)", before, after)
	}
}

// TestXlcovExtendLTARejectsMalformedTSValidationData covers extendLTA's buildTimeStampValidationData
// error branch (xades_lta.go:45): a malformed CRL/OCSP in TimeStampValidationData must abort the
// extend (INV-XADES-VALUE-WELLFORMED) before any archive timestamp is requested from the TSA.
func TestXlcovExtendLTARejectsMalformedTSValidationData(t *testing.T) {
	cases := []struct {
		name string
		vd   *ValidationData
	}{
		{"bad crl", &ValidationData{CRLs: [][]byte{[]byte("not a crl")}}},
		{"bad ocsp", &ValidationData{OCSPResponses: [][]byte{[]byte("not an ocsp")}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc, sigEl, _, tsa, _, _, _, _ := ltaSigner(t)
			before := len(ltUSP(t, sigEl).ChildElements())
			err := Extend(doc, sigEl, LevelLTA, ExtendOptions{TSA: tsa, TimeStampValidationData: tc.vd})
			if err == nil {
				t.Fatal("malformed TimeStampValidationData must abort LevelLTA")
			}
			// Nothing should have been appended (the build failed before AddChild / the ATS request).
			if after := len(ltUSP(t, sigEl).ChildElements()); after != before {
				t.Errorf("a failed LevelLTA must not mutate the signature (children %d -> %d)", before, after)
			}
		})
	}
}

// TestXlcovParseTimeStampValidationDataRejectsMalformed covers parseTimeStampValidationData's two
// error branches (xades_lta.go:214): a malformed embedded certificate, and a malformed embedded
// CRL/OCSP, inside a xadesv141:TimeStampValidationData. A surviving value would let the timestamps'
// validation material be parsed from non-DER bytes.
func TestXlcovParseTimeStampValidationDataRejectsMalformed(t *testing.T) {
	ca, caKey := testCA(t)
	goodCRL := base64.StdEncoding.EncodeToString(testCRL(t, ca, caKey))

	// usp with one TimeStampValidationData carrying a non-certificate EncapsulatedX509Certificate.
	uspBadCert := xlcovWrapV141(etree.NewElement("xades:UnsignedSignatureProperties"))
	tsvd := uspBadCert.CreateElement("xadesv141:TimeStampValidationData")
	cv := tsvd.CreateElement("xades:CertificateValues")
	cv.CreateElement("xades:EncapsulatedX509Certificate").SetText(base64.StdEncoding.EncodeToString([]byte("not a cert")))
	if _, err := parseTimeStampValidationData(uspBadCert); err == nil {
		t.Error("TimeStampValidationData with a non-certificate value must be rejected")
	} else if !strings.Contains(err.Error(), "TimeStampValidationData") {
		t.Errorf("error %q should be wrapped as TimeStampValidationData", err)
	}

	// usp with one TimeStampValidationData carrying a malformed CRL value.
	uspBadCRL := xlcovWrapV141(etree.NewElement("xades:UnsignedSignatureProperties"))
	tsvd2 := uspBadCRL.CreateElement("xadesv141:TimeStampValidationData")
	rv := tsvd2.CreateElement("xades:RevocationValues")
	rv.CreateElement("xades:CRLValues").CreateElement("xades:EncapsulatedCRLValue").
		SetText(base64.StdEncoding.EncodeToString([]byte("not a crl")))
	if _, err := parseTimeStampValidationData(uspBadCRL); err == nil {
		t.Error("TimeStampValidationData with a malformed CRL value must be rejected")
	} else if !strings.Contains(err.Error(), "TimeStampValidationData") {
		t.Errorf("error %q should be wrapped as TimeStampValidationData", err)
	}

	// Sanity: a well-formed TimeStampValidationData parses (so the cases above reject the value).
	uspGood := xlcovWrapV141(etree.NewElement("xades:UnsignedSignatureProperties"))
	tsvd3 := uspGood.CreateElement("xadesv141:TimeStampValidationData")
	rvg := tsvd3.CreateElement("xades:RevocationValues")
	rvg.CreateElement("xades:CRLValues").CreateElement("xades:EncapsulatedCRLValue").SetText(goodCRL)
	infos, err := parseTimeStampValidationData(uspGood)
	if err != nil {
		t.Fatalf("well-formed TimeStampValidationData must parse: %v", err)
	}
	if len(infos) != 1 || len(infos[0].CRLs) != 1 {
		t.Fatalf("expected one TimeStampValidationData with one CRL, got %+v", infos)
	}
}

// TestXlcovArchiveTimeStampInputIncludeErrors covers the Include error branches of
// archiveTimeStampInput (xades_lta.go:125 objectReferenceTarget, 129 resolveID): when a
// distributed ArchiveTimeStamp's Include carries an unparsable URI or one that resolves
// ambiguously, the imprint is undefined and must fail (never fall through to a whole-document
// canonicalization). beforeElem here is a hand-built ArchiveTimeStamp carrying the bad Include.
func TestXlcovArchiveTimeStampInputIncludeErrors(t *testing.T) {
	doc, sigEl, _, _, _, _, _, _ := ltaSigner(t)
	sig, err := ParseSignature(sigEl)
	if err != nil {
		t.Fatal(err)
	}
	qp := findQualifyingProperties(sigEl)
	usp := ensureUnsignedSignatureProperties(qp)

	t.Run("unparsable include uri", func(t *testing.T) {
		// An Include URI with no leading '#' is not a same-document reference → objectReferenceTarget
		// errors (xades_lta.go:125). Assert the specific wrapped error so that removing this guard —
		// which would fall through to the downstream "resolves to no element" guard with an empty id,
		// also fail-closed but with a different (less precise) diagnostic — is detected, not masked by
		// the second guard.
		ats := nsWrap(etree.NewElement("xadesv141:ArchiveTimeStamp"))
		ats.CreateElement("xades:Include").CreateAttr(attrURI, "no-hash-prefix")
		usp.AddChild(ats)
		defer usp.RemoveChild(ats)
		_, err := archiveTimeStampInput(doc, sig, qp, usp, ats, AlgExcC14N, nil, defaultIDAttrs)
		if err == nil {
			t.Fatal("an Include URI without a #id must fail the imprint computation")
		}
		if !strings.Contains(err.Error(), "is not a same-document") {
			t.Errorf("error %q should come from the ObjectReference guard (not a same-document #id)", err)
		}
	})

	t.Run("ambiguous include target", func(t *testing.T) {
		// Two elements sharing the Include's referenced Id → resolveID errors
		// (signature-wrapping risk, xades_lta.go:129). Assert the wrapping-risk diagnostic so removing
		// this guard — which falls through to the "resolves to no element" guard (resolveID returns a
		// nil target on the dup error), still fail-closed but reporting a DIFFERENT, security-relevant-
		// ly weaker cause — is detected rather than masked by that downstream guard.
		root := doc.Root()
		dupA := root.CreateElement("dupholder")
		dupA.CreateAttr(attrID, "xlcov-dup-id")
		dupB := root.CreateElement("dupholder")
		dupB.CreateAttr(attrID, "xlcov-dup-id")
		defer func() {
			root.RemoveChild(dupA)
			root.RemoveChild(dupB)
		}()
		ats := nsWrap(etree.NewElement("xadesv141:ArchiveTimeStamp"))
		ats.CreateElement("xades:Include").CreateAttr(attrURI, "#xlcov-dup-id")
		usp.AddChild(ats)
		defer usp.RemoveChild(ats)
		_, err := archiveTimeStampInput(doc, sig, qp, usp, ats, AlgExcC14N, nil, defaultIDAttrs)
		if err == nil {
			t.Fatal("an Include resolving to multiple elements must fail the imprint computation")
		}
		if !strings.Contains(err.Error(), "multiple elements") {
			t.Errorf("error %q should report the signature-wrapping (multiple elements) cause", err)
		}
	})
}

// TestXlcovAssertDigestRejects covers both assertDigest branches (xades_lt.go:237): an unsupported
// digest method propagates the digest() error (xades_lt.go:239), and a digest that does not equal
// the wanted value is rejected with the INV-XADES-REF-VALUE-MATCH error (the equality branch). A
// match returns nil. assertDigest is the load-bearing check behind validateRefValueConsistency, so
// neither failure may be swallowed.
func TestXlcovAssertDigestRejects(t *testing.T) {
	data := []byte("payload")
	good, err := digest(AlgSHA256, data)
	if err != nil {
		t.Fatal(err)
	}

	// Unsupported method ⇒ digest() errors ⇒ assertDigest propagates it (xades_lt.go:239).
	if err := assertDigest(AlgorithmID("urn:not-a-digest"), good, data, "X"); err == nil {
		t.Error("assertDigest with an unsupported digest method must error, not be swallowed")
	}
	// Wrong want ⇒ mismatch (xades_lt.go:242).
	wrong := make([]byte, len(good))
	if err := assertDigest(AlgSHA256, wrong, data, "X"); err == nil {
		t.Error("assertDigest must reject a digest that does not equal the wanted value")
	} else if !strings.Contains(err.Error(), "INV-XADES-REF-VALUE-MATCH") {
		t.Errorf("mismatch error %q should cite INV-XADES-REF-VALUE-MATCH", err)
	}
	// Correct want ⇒ nil (so the rejections above are the guard firing, not always-error).
	if err := assertDigest(AlgSHA256, good, data, "X"); err != nil {
		t.Errorf("assertDigest of a matching digest must pass: %v", err)
	}
}

// TestXlcovExtendLTARejectsBadImprintDigest covers extendLTA's imprintHash error branch
// (xades_lta.go:37): an unsupported ImprintDigest must abort the extend before any TSA round-trip.
func TestXlcovExtendLTARejectsBadImprintDigest(t *testing.T) {
	doc, sigEl, _, tsa, _, _, _, _ := ltaSigner(t)
	before := len(ltUSP(t, sigEl).ChildElements())
	err := Extend(doc, sigEl, LevelLTA, ExtendOptions{TSA: tsa, ImprintDigest: AlgorithmID("urn:not-a-digest")})
	if err == nil {
		t.Fatal("LevelLTA with an unsupported ImprintDigest must error")
	}
	if after := len(ltUSP(t, sigEl).ChildElements()); after != before {
		t.Errorf("a failed LevelLTA must not mutate the signature (children %d -> %d)", before, after)
	}
}

// xlcovErrTSA is a TSAClient that always fails, to drive extendLTA's TSA.Timestamp error branch.
type xlcovErrTSA struct{}

func (xlcovErrTSA) Timestamp(ctx context.Context, input []byte, hash crypto.Hash) ([]byte, error) {
	return nil, errors.New("xlcov: TSA unavailable")
}

// TestXlcovExtendLTAPropagatesTSAError covers extendLTA's TSA.Timestamp error branch
// (xades_lta.go:68): when the TSA round-trip fails, the extend must fail and embed no archive
// timestamp (fail-closed — never a partial B-LTA with the validation data but no timestamp).
func TestXlcovExtendLTAPropagatesTSAError(t *testing.T) {
	doc, sigEl, _, _, _, _, _, _ := ltaSigner(t)
	before := len(ltUSP(t, sigEl).ChildElements())
	err := Extend(doc, sigEl, LevelLTA, ExtendOptions{TSA: xlcovErrTSA{}})
	if err == nil {
		t.Fatal("a failing TSA must make LevelLTA fail")
	}
	if !strings.Contains(err.Error(), "TSA unavailable") {
		t.Errorf("the TSA error should propagate; got %v", err)
	}
	usp := ltUSP(t, sigEl)
	if after := len(usp.ChildElements()); after != before {
		t.Errorf("a failed LevelLTA must not append properties (children %d -> %d)", before, after)
	}
	if len(xadesChildren(usp, "ArchiveTimeStamp")) != 0 {
		t.Error("no ArchiveTimeStamp may be embedded when the TSA fails")
	}
}
