package xmldsig

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
)

// baselineSig builds a XAdES signature augmented up to the given baseline level, returning the
// document, the signature element, the CA roots, and the TSA roots.
func baselineSig(t *testing.T, level BaselineLevel) (*etree.Document, *etree.Element, *x509.CertPool, *x509.CertPool) {
	t.Helper()
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	// SigningTime is mandatory at every baseline level (Table 2), so a conformant signature sets it.
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{SigningTime: time.Unix(gSts, 0)}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	tsa := newTestTSA(t)
	if level >= BaselineBT {
		if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
			t.Fatalf("extend T: %v", err)
		}
	}
	if level >= BaselineBLT {
		crl := revokingCRL(t, ca, caKey, time.Unix(revPast, 0), time.Unix(revFuture, 0))
		if err := Extend(doc, sigEl, LevelLT, ExtendOptions{ValidationData: &ValidationData{Certificates: []*x509.Certificate{ca}, CRLs: [][]byte{crl}}}); err != nil {
			t.Fatalf("extend LT: %v", err)
		}
	}
	if level >= BaselineBLTA {
		if err := Extend(doc, sigEl, LevelLTA, ExtendOptions{TSA: tsa, TimeStampValidationData: &ValidationData{Certificates: []*x509.Certificate{tsa.caCert, tsa.cert}}}); err != nil {
			t.Fatalf("extend LTA: %v", err)
		}
	}
	return doc, sigEl, rootsOf(ca), tsa.roots
}

func TestDetectBaseline(t *testing.T) {
	for _, level := range []BaselineLevel{BaselineBB, BaselineBT, BaselineBLT, BaselineBLTA} {
		doc, sigEl, _, _ := baselineSig(t, level)
		_ = doc
		got, ok := DetectBaseline(sigEl)
		if !ok || got != level {
			t.Errorf("DetectBaseline for a %s signature: got %s (ok=%v), want %s", level, got, ok, level)
		}
	}
}

func TestCheckBaselineCumulative(t *testing.T) {
	// A signature at level L structurally conforms to L and every lower level (the levels are
	// cumulative in mandatory presence), and fails the levels above it that add a hard requirement
	// (B-T+ require a SignatureTimeStamp; B-LTA requires an archive timestamp).
	bb, sigBB, _, _ := baselineSig(t, BaselineBB)
	_ = bb
	if err := CheckBaseline(sigBB, BaselineBB); err != nil {
		t.Errorf("B-B signature should conform to B-B: %v", err)
	}
	if err := CheckBaseline(sigBB, BaselineBT); err == nil {
		t.Error("B-B signature (no SignatureTimeStamp) must not conform to B-T")
	}

	_, sigBT, _, _ := baselineSig(t, BaselineBT)
	if err := CheckBaseline(sigBT, BaselineBT); err != nil {
		t.Errorf("B-T signature should conform to B-T: %v", err)
	}
	if err := CheckBaseline(sigBT, BaselineBLT); err == nil {
		t.Error("B-T signature without CertificateValues/RevocationValues must not conform to B-LT")
	}
	if err := CheckBaseline(sigBT, BaselineBLTA); err == nil {
		t.Error("B-T signature (no archive timestamp) must not conform to B-LTA")
	}

	_, sigBLTA, _, _ := baselineSig(t, BaselineBLTA)
	for _, l := range []BaselineLevel{BaselineBB, BaselineBT, BaselineBLT, BaselineBLTA} {
		if err := CheckBaseline(sigBLTA, l); err != nil {
			t.Errorf("B-LTA signature should conform to %s: %v", l, err)
		}
	}
	_, sigBLTAWithoutTSVD, _, _ := baselineSig(t, BaselineBLTA)
	usp := xadesChild(xadesChild(findQualifyingProperties(sigBLTAWithoutTSVD), "UnsignedProperties"), "UnsignedSignatureProperties")
	for _, tsvd := range childElems(usp, NamespaceXAdES141, "TimeStampValidationData") {
		usp.RemoveChild(tsvd)
	}
	if err := CheckBaseline(sigBLTAWithoutTSVD, BaselineBLTA); err == nil {
		t.Error("B-LTA signature without TimeStampValidationData must not conform to B-LTA")
	}
}

func TestCheckBaselineForbidsLegacyForms(t *testing.T) {
	// A V1 form (here SigningCertificate, replaced by SigningCertificateV2 in baseline signatures) is
	// "shall not be present" at every baseline level.
	_, sigEl, _, _ := baselineSig(t, BaselineBB)
	ssp := xadesChild(xadesChild(findQualifyingProperties(sigEl), "SignedProperties"), "SignedSignatureProperties")
	ssp.CreateElement("xades:SigningCertificate")
	for _, l := range []BaselineLevel{BaselineBB, BaselineBT, BaselineBLT, BaselineBLTA} {
		if err := CheckBaseline(sigEl, l); err == nil {
			t.Errorf("a signature carrying the V1 SigningCertificate must not conform to %s", l)
		}
	}
}

func TestCheckBaselineForbidsRefsAtBLT(t *testing.T) {
	// CompleteCertificateRefsV2 is allowed at B-B/B-T ("*") but "shall not be present" at B-LT/B-LTA
	// (the baseline B-LT/B-LTA model embeds values, not references).
	_, sigEl, _, _ := baselineSig(t, BaselineBLT)
	usp := xadesChild(xadesChild(findQualifyingProperties(sigEl), "UnsignedProperties"), "UnsignedSignatureProperties")
	usp.CreateElement("xades:CompleteCertificateRefsV2")
	if err := CheckBaseline(sigEl, BaselineBT); err != nil {
		t.Errorf("CompleteCertificateRefsV2 is allowed at B-T: %v", err)
	}
	if err := CheckBaseline(sigEl, BaselineBLT); err == nil {
		t.Error("CompleteCertificateRefsV2 must not conform to B-LT")
	}
}

func TestCheckBaselineForbidsV132ArchiveTimeStamp(t *testing.T) {
	// The v1.3.2 ArchiveTimeStamp is forbidden; only the v1.4.1 form is the baseline archive timestamp.
	_, sigEl, _, _ := baselineSig(t, BaselineBLTA)
	usp := xadesChild(xadesChild(findQualifyingProperties(sigEl), "UnsignedProperties"), "UnsignedSignatureProperties")
	bad := usp.CreateElement("xades:ArchiveTimeStamp") // xades: → v1.3.2 namespace
	bad.CreateAttr("xmlns:xades", NamespaceXAdES)
	if err := CheckBaseline(sigEl, BaselineBLTA); err == nil {
		t.Error("a v1.3.2 ArchiveTimeStamp must not conform to B-LTA")
	}
}

func TestCheckBaselineMissingSigningCertV2(t *testing.T) {
	// Removing the (mandatory) SigningCertificateV2 breaks conformance at every level.
	_, sigEl, _, _ := baselineSig(t, BaselineBB)
	ssp := xadesChild(xadesChild(findQualifyingProperties(sigEl), "SignedProperties"), "SignedSignatureProperties")
	ssp.RemoveChild(xadesChild(ssp, "SigningCertificateV2"))
	if err := CheckBaseline(sigEl, BaselineBB); err == nil {
		t.Error("a signature without SigningCertificateV2 must not conform to B-B")
	}
}

func TestCheckBaselineNotXAdES(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	coreSig, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckBaseline(coreSig, BaselineBB); err == nil {
		t.Error("a non-XAdES signature must not conform to any baseline level")
	}
	if _, ok := DetectBaseline(coreSig); ok {
		t.Error("DetectBaseline must report not-ok for a non-XAdES signature")
	}
}

func TestCheckBaselineExactlyOne(t *testing.T) {
	// SigningCertificateV2 has cardinality 1 (exactly one): a second instance violates conformance.
	_, sigEl, _, _ := baselineSig(t, BaselineBB)
	ssp := xadesChild(xadesChild(findQualifyingProperties(sigEl), "SignedProperties"), "SignedSignatureProperties")
	ssp.CreateElement("xades:SigningCertificateV2")
	if err := CheckBaseline(sigEl, BaselineBB); err == nil {
		t.Error("two SigningCertificateV2 (cardinality 1) must not conform to B-B")
	}
}

func TestCheckBaselineAccumulatesViolations(t *testing.T) {
	// CheckBaseline reports every violation, not just the first.
	_, sigEl, _, _ := baselineSig(t, BaselineBB)
	ssp := xadesChild(xadesChild(findQualifyingProperties(sigEl), "SignedProperties"), "SignedSignatureProperties")
	ssp.CreateElement("xades:SigningCertificate")       // forbidden V1 form
	ssp.CreateElement("xades:SignatureProductionPlace") // forbidden V1 form
	err := CheckBaseline(sigEl, BaselineBB)
	if err == nil {
		t.Fatal("expected violations")
	}
	if msg := err.Error(); !strings.Contains(msg, "SigningCertificate") || !strings.Contains(msg, "SignatureProductionPlace") {
		t.Errorf("both violations should be reported; got %q", msg)
	}
}

func TestCheckBaselineInvalidLevel(t *testing.T) {
	// An out-of-range BaselineLevel returns an error rather than panicking on the rules-array index.
	doc, sigEl, roots, _ := baselineSig(t, BaselineBB)
	if err := CheckBaseline(sigEl, BaselineLevel(99)); err == nil {
		t.Error("an out-of-range baseline level must return an error")
	}
	// And through the verifier (RequireBaseline) it surfaces as a constraint failure, not a panic.
	bad := BaselineLevel(99)
	rep := (&Verifier{Roots: roots, RequireBaseline: &bad}).Validate(doc, sigEl, ProcessBasic)
	if rep.Indication != Indeterminate || rep.SubIndication != SigConstraintsFailure {
		t.Errorf("invalid RequireBaseline level: got %s/%s, want INDETERMINATE/SIG_CONSTRAINTS_FAILURE", rep.Indication, rep.SubIndication)
	}
}

func TestRequireBaselineFeedsSAV(t *testing.T) {
	// A B-T requirement on a B-B signature (no SignatureTimeStamp) is a §5.2.8 SAV failure.
	bb, sigBB, rootsBB, _ := baselineSig(t, BaselineBB)
	bt := BaselineBT
	if rep := (&Verifier{Roots: rootsBB, RequireBaseline: &bt}).Validate(bb, sigBB, ProcessBasic); rep.Indication != Indeterminate || rep.SubIndication != SigConstraintsFailure {
		t.Errorf("RequireBaseline B-T on a B-B signature: got %s/%s, want INDETERMINATE/SIG_CONSTRAINTS_FAILURE", rep.Indication, rep.SubIndication)
	}
	// A B-T signature satisfies the same requirement.
	doc, sigBT, roots, tsaRoots := baselineSig(t, BaselineBT)
	if rep := (&Verifier{Roots: roots, TSARoots: tsaRoots, RequireBaseline: &bt}).Validate(doc, sigBT, ProcessBasic); rep.Indication != Passed {
		t.Errorf("RequireBaseline B-T on a B-T signature: got %s/%s, want TOTAL-PASSED (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}
