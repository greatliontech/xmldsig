package xmldsig

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"strings"
	"testing"

	"github.com/beevik/etree"
)

// sgcovNonSignerKey is a crypto.PrivateKey that does NOT implement crypto.Signer, used to drive
// checkCertKeyMatch's first guard (the signing key cannot produce a public key to compare).
type sgcovNonSignerKey struct{}

// sgcovUncomparablePub is an x509 certificate public key whose dynamic type does NOT expose an
// Equal(crypto.PublicKey) bool method, used to drive checkCertKeyMatch's second guard.
type sgcovUncomparablePub struct{}

// sgcovFailTSA is a TSAClient whose Timestamp always fails, used to drive the timestamp-token
// error branches of extendT and addDataObjectTimeStamps.
type sgcovFailTSA struct{}

func (sgcovFailTSA) Timestamp(_ context.Context, _ []byte, _ crypto.Hash) ([]byte, error) {
	return nil, errors.New("sgcov: TSA refused")
}

// sgcovManifestSig signs doc with a single signed ds:Manifest holding the given inner references,
// returning the produced ds:Signature. It is the shared fixture for the renewed-digests error
// paths, mirroring renewed_digests_test.go's construction.
func sgcovManifestSig(t *testing.T, doc *Document, mani ManifestSpec) *Element {
	t.Helper()
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).Sign(doc, &Request{
		Manifests: []ManifestSpec{mani},
		Parent:    doc.Root(),
	})
	if err != nil {
		t.Fatalf("sign manifest: %v", err)
	}
	return sigEl
}

// TestSgcovCheckCertKeyMatchGuards covers the two reject branches of checkCertKeyMatch
// (signer.go:171) that the happy/mismatch paths leave unexercised: a key that is not a
// crypto.Signer, and a certificate public key that cannot be compared. Both must REJECT.
func TestSgcovCheckCertKeyMatchGuards(t *testing.T) {
	t.Run("non-signer key", func(t *testing.T) {
		cert, _ := selfSignedCert(t)
		if err := checkCertKeyMatch(cert, sgcovNonSignerKey{}); err == nil {
			t.Fatal("checkCertKeyMatch accepted a key that is not a crypto.Signer")
		}
	})
	t.Run("uncomparable certificate public key", func(t *testing.T) {
		kp := rsaKey(t)
		// A certificate whose PublicKey has no Equal(crypto.PublicKey) bool method must be rejected
		// rather than silently treated as matching.
		cert := &x509.Certificate{PublicKey: sgcovUncomparablePub{}}
		if err := checkCertKeyMatch(cert, kp.priv); err == nil {
			t.Fatal("checkCertKeyMatch accepted a certificate whose public key cannot be compared")
		}
	})
	t.Run("matching key accepted", func(t *testing.T) {
		// Anchor: the same routine must ACCEPT a genuine cert/key pair, so the rejections above are
		// real guards, not a function that always errors.
		cert, key := selfSignedCert(t)
		if err := checkCertKeyMatch(cert, key); err != nil {
			t.Fatalf("checkCertKeyMatch rejected a matching cert/key pair: %v", err)
		}
	})
}

// TestSgcovSignNoReferences covers Sign's empty-request guard (signer.go:216): a Request with no
// References and no Manifests must be rejected, never producing an empty Signature.
func TestSgcovSignNoReferences(t *testing.T) {
	kp := rsaKey(t)
	doc := parseDoc(t, `<root><a Id="a1">A</a></root>`)
	parent := doc.Root()
	before := len(parent.Etree().ChildElements())
	sigEl, err := (&Signer{Key: kp.priv}).Sign(doc, &Request{Parent: parent})
	if err == nil {
		t.Fatal("Sign accepted a request with no references and no manifests")
	}
	if sigEl != nil {
		t.Errorf("expected nil Signature on error, got %v", sigEl)
	}
	if after := len(parent.Etree().ChildElements()); after != before {
		t.Errorf("tree mutated on rejected request: before=%d after=%d", before, after)
	}
}

// TestSgcovSignConfigError covers Sign's config()-error propagation (signer.go:212): a Signer with
// no key fails config() and Sign must surface that error before touching the document.
func TestSgcovSignConfigError(t *testing.T) {
	doc := parseDoc(t, `<root><a Id="a1">A</a></root>`)
	parent := doc.Root()
	before := len(parent.Etree().ChildElements())
	if _, err := (&Signer{}).Sign(doc, &Request{References: []RefSpec{{URI: "#a1"}}, Parent: parent}); err == nil {
		t.Fatal("Sign accepted a keyless Signer")
	}
	if after := len(parent.Etree().ChildElements()); after != before {
		t.Errorf("tree mutated despite config error: before=%d after=%d", before, after)
	}
}

// TestSgcovSignNoRootElement covers Sign's missing-root guard (signer.go:230-233): when Parent is
// nil and the document has no root element, Sign must error rather than dereference a nil root.
func TestSgcovSignNoRootElement(t *testing.T) {
	kp := rsaKey(t)
	doc := FromEtree(etree.NewDocument()) // empty: no root element
	if _, err := (&Signer{Key: kp.priv}).Sign(doc, &Request{References: []RefSpec{{URI: ""}}}); err == nil {
		t.Fatal("Sign accepted a request against a document with no root element")
	}
}

// TestSgcovSignDetachedNoReferences covers SignDetached's empty-variadic guard (signer.go:285):
// calling it with zero references must be rejected. The assertion pins SignDetached's OWN error
// message (not Sign's downstream "no references"), so neutering the guard — which would let the
// call fall through to Sign's different rejection — is caught.
func TestSgcovSignDetachedNoReferences(t *testing.T) {
	kp := rsaKey(t)
	doc := parseDoc(t, `<root><a Id="a1">A</a></root>`)
	_, err := (&Signer{Key: kp.priv}).SignDetached(doc)
	if err == nil {
		t.Fatal("SignDetached accepted zero references")
	}
	if !strings.Contains(err.Error(), "SignDetached requires at least one reference") {
		t.Errorf("error = %q, want SignDetached's own empty-references rejection", err)
	}
}

// TestSgcovSignDetachedConfigError covers SignDetached's config()-error branch (signer.go:282):
// a keyless Signer must fail before reference defaulting.
func TestSgcovSignDetachedConfigError(t *testing.T) {
	doc := parseDoc(t, `<root><a Id="a1">A</a></root>`)
	if _, err := (&Signer{}).SignDetached(doc, RefSpec{URI: "#a1"}); err == nil {
		t.Fatal("SignDetached accepted a keyless Signer")
	}
}

// TestSgcovSignEnvelopingConfigError covers SignEnveloping's config()-error branch (signer.go:303):
// a keyless Signer must fail before building the enveloping Object.
func TestSgcovSignEnvelopingConfigError(t *testing.T) {
	data := etree.NewElement("payload")
	data.SetText("x")
	if _, err := (&Signer{}).SignEnveloping(FromEtreeElement(data)); err == nil {
		t.Fatal("SignEnveloping accepted a keyless Signer")
	}
}

// TestSgcovSignEnvelopingDataObjectTSAFail covers SignEnveloping's signInPlace-error branch
// (signer.go:327): a XAdES Signer configured with DataObjectTimeStamps but whose TSA refuses must
// surface the failure out of SignEnveloping (the token is computed during signInPlace).
func TestSgcovSignEnvelopingDataObjectTSAFail(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	signer := &Signer{
		Key:   leafKey,
		Certs: []*x509.Certificate{leaf},
		TSA:   sgcovFailTSA{},
		XAdES: &XAdESProperties{DataObjectTimeStamps: []DataObjectTimeStamp{{}}},
	}
	data := etree.NewElement("payload")
	data.SetText("x")
	if _, err := signer.SignEnveloping(FromEtreeElement(data)); err == nil {
		t.Fatal("SignEnveloping ignored a failing data-object timestamp TSA")
	}
}

// TestSgcovFillReferenceDigestsErrors covers the two error returns of fillReferenceDigests
// (signer.go:364): a malformed ds:Reference (no DigestMethod/DigestValue) fails parseReference,
// and a Reference naming an unknown digest algorithm fails the digest computation. Both must
// propagate, never silently writing an empty/garbage DigestValue.
func TestSgcovFillReferenceDigestsErrors(t *testing.T) {
	t.Run("parseReference error", func(t *testing.T) {
		doc := parseDoc(t, `<root><a Id="a1">A</a></root>`)
		// A container holding a ds:Reference that lacks DigestMethod/DigestValue: parseReference rejects it.
		container := etree.NewElement("ds:SignedInfo")
		container.CreateAttr("xmlns:ds", NamespaceDS)
		ref := container.CreateElement("ds:Reference")
		ref.CreateAttr(attrURI, "#a1")
		if err := fillReferenceDigests(etreeDoc(doc), container); err == nil {
			t.Fatal("fillReferenceDigests accepted a Reference missing DigestMethod/DigestValue")
		}
	})
	t.Run("unknown digest algorithm", func(t *testing.T) {
		doc := parseDoc(t, `<root><a Id="a1">A</a></root>`)
		container := etree.NewElement("ds:SignedInfo")
		container.CreateAttr("xmlns:ds", NamespaceDS)
		ref := container.CreateElement("ds:Reference")
		ref.CreateAttr(attrURI, "#a1")
		ref.CreateElement("ds:DigestMethod").CreateAttr(attrAlgorithm, "urn:sgcov:no-such-digest")
		ref.CreateElement("ds:DigestValue")
		if err := fillReferenceDigests(etreeDoc(doc), container); err == nil {
			t.Fatal("fillReferenceDigests accepted a Reference with an unknown digest algorithm")
		}
	})
	t.Run("valid reference filled", func(t *testing.T) {
		// Anchor: a well-formed Reference must succeed and have a non-empty DigestValue written,
		// so the rejections above are guards and not a function that always errors.
		doc := parseDoc(t, `<root><a Id="a1">A</a></root>`)
		container := etree.NewElement("ds:SignedInfo")
		container.CreateAttr("xmlns:ds", NamespaceDS)
		ref := container.CreateElement("ds:Reference")
		ref.CreateAttr(attrURI, "#a1")
		ref.CreateElement("ds:DigestMethod").CreateAttr(attrAlgorithm, string(AlgSHA256))
		ref.CreateElement("ds:DigestValue")
		if err := fillReferenceDigests(etreeDoc(doc), container); err != nil {
			t.Fatalf("fillReferenceDigests rejected a valid Reference: %v", err)
		}
		if dv := childElem(ref, NamespaceDS, elemDigestValue); dv == nil || dv.Text() == "" {
			t.Fatal("fillReferenceDigests did not write a DigestValue for a valid Reference")
		}
	})
}

// sgcovBESSig produces a XAdES-BES signature (with QualifyingProperties) over doc, returning the
// Signature element ready for Extend. Shared by the extendT error-path tests.
func sgcovBESSig(t *testing.T, doc *Document) *Element {
	t.Helper()
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).
		SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatalf("sign BES: %v", err)
	}
	if findQualifyingProperties(etreeEl(sigEl)) == nil {
		t.Fatal("expected a XAdES signature with QualifyingProperties")
	}
	return sigEl
}

// TestSgcovExtendTNilTSA covers extendT's TSA-nil guard (extend.go:124): ExtendT without a TSA
// client must be rejected, never silently producing no timestamp.
func TestSgcovExtendTNilTSA(t *testing.T) {
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl := sgcovBESSig(t, doc)
	if err := ExtendT(doc, sigEl, nil, ExtendTOptions{}); err == nil {
		t.Fatal("ExtendT extend succeeded with no TSA client")
	}
}

// TestSgcovExtendTUnsupportedImprintDigest covers extendT's imprintHash()-error branch
// (extend.go:131): an unsupported ImprintDigest must abort the extension. The assertion pins the
// imprintHash-specific message ("unsupported imprint digest") so a mutation that swallows the
// imprintHash error — letting a zero hash flow to the TSA and surface a different failure — is
// caught, and no SignatureTimeStamp must have been emitted.
func TestSgcovExtendTUnsupportedImprintDigest(t *testing.T) {
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl := sgcovBESSig(t, doc)
	err := ExtendT(doc, sigEl, newTestTSA(t), ExtendTOptions{ImprintDigest: "urn:sgcov:no-such-digest"})
	if err == nil {
		t.Fatal("ExtendT succeeded with an unsupported imprint digest")
	}
	if !strings.Contains(err.Error(), "unsupported imprint digest") {
		t.Errorf("error = %q, want the imprintHash unsupported-digest rejection", err)
	}
	usp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "UnsignedProperties"), "UnsignedSignatureProperties")
	if usp != nil && xadesChild(usp, "SignatureTimeStamp") != nil {
		t.Error("a SignatureTimeStamp was added despite the unsupported imprint digest")
	}
}

// TestSgcovExtendTTSAFailure covers extendT's TSA-token error branch (extend.go:140): when the TSA
// refuses, the failure must propagate rather than emit an empty SignatureTimeStamp.
func TestSgcovExtendTTSAFailure(t *testing.T) {
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl := sgcovBESSig(t, doc)
	if err := ExtendT(doc, sigEl, sgcovFailTSA{}, ExtendTOptions{}); err == nil {
		t.Fatal("ExtendT succeeded despite a failing TSA")
	}
	// No SignatureTimeStamp must have been added on failure.
	usp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "UnsignedProperties"), "UnsignedSignatureProperties")
	if usp != nil && xadesChild(usp, "SignatureTimeStamp") != nil {
		t.Error("a SignatureTimeStamp was added despite the TSA failure")
	}
}

// TestSgcovAddDataObjectTimeStampsNilTSA covers addDataObjectTimeStamps's TSA-nil guard
// (extend.go:156): configuring DataObjectTimeStamps without a Signer.TSA must fail signing.
func TestSgcovAddDataObjectTimeStampsNilTSA(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	signer := &Signer{
		Key:   leafKey,
		Certs: []*x509.Certificate{leaf},
		// no TSA
		XAdES: &XAdESProperties{DataObjectTimeStamps: []DataObjectTimeStamp{{}}},
	}
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	if _, err := signer.SignEnveloped(doc, doc.Root()); err == nil {
		t.Fatal("signing with DataObjectTimeStamps but no TSA succeeded")
	}
}

// TestSgcovAddDataObjectTimeStampsUnsupportedImprint covers addDataObjectTimeStamps's
// digestHash-!ok branch (extend.go:201): a DataObjectTimeStamp naming an unsupported imprint
// digest must abort signing.
func TestSgcovAddDataObjectTimeStampsUnsupportedImprint(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	signer := &Signer{
		Key:   leafKey,
		Certs: []*x509.Certificate{leaf},
		TSA:   newTestTSA(t),
		XAdES: &XAdESProperties{DataObjectTimeStamps: []DataObjectTimeStamp{{ImprintDigest: "urn:sgcov:no-such-digest"}}},
	}
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	if _, err := signer.SignEnveloped(doc, doc.Root()); err == nil {
		t.Fatal("signing with an unsupported data-object imprint digest succeeded")
	}
}

// TestSgcovAddDataObjectTimeStampsTSAFailure covers addDataObjectTimeStamps's Timestamp-error
// branch (extend.go:204): a failing TSA must abort signing, not produce an unstamped signature.
func TestSgcovAddDataObjectTimeStampsTSAFailure(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	signer := &Signer{
		Key:   leafKey,
		Certs: []*x509.Certificate{leaf},
		TSA:   sgcovFailTSA{},
		XAdES: &XAdESProperties{DataObjectTimeStamps: []DataObjectTimeStamp{{}}},
	}
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	if _, err := signer.SignEnveloped(doc, doc.Root()); err == nil {
		t.Fatal("signing with a failing data-object timestamp TSA succeeded")
	}
}

// TestSgcovBuildRenewedDigestsV2MissingDigestMethod covers buildRenewedDigestsV2's
// DigestMethod-empty guard (renewed_digests.go:19): a spec with no DigestMethod must be rejected.
// The assertion pins the guard's own message ("requires a DigestMethod") so neutering the guard —
// which would let the empty algorithm flow downstream and surface a different "unknown digest"
// error — is caught.
func TestSgcovBuildRenewedDigestsV2MissingDigestMethod(t *testing.T) {
	doc := parseDoc(t, `<root><d1 Id="d1">payload</d1></root>`)
	sigEl := sgcovManifestSig(t, doc, ManifestSpec{Id: "mani1", References: []RefSpec{{URI: "#d1"}}})
	_, err := buildRenewedDigestsV2(etreeDoc(doc), etreeEl(sigEl), &RenewedDigestsSpec{})
	if err == nil {
		t.Fatal("buildRenewedDigestsV2 accepted an empty DigestMethod")
	}
	if !strings.Contains(err.Error(), "requires a DigestMethod") {
		t.Errorf("error = %q, want the empty-DigestMethod rejection", err)
	}
}

// TestSgcovBuildRenewedDigestsV2NoManifest covers buildRenewedDigestsV2's count==0 guard
// (renewed_digests.go:67): a signature with no signed ds:Manifest references must be rejected
// (§5.5.3 forbids the property then).
func TestSgcovBuildRenewedDigestsV2NoManifest(t *testing.T) {
	kp := rsaKey(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	// A plain enveloped (non-manifest) signature: signedManifestElements finds nothing => count==0.
	sigEl, err := (&Signer{Key: kp.priv}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := buildRenewedDigestsV2(etreeDoc(doc), etreeEl(sigEl), &RenewedDigestsSpec{DigestMethod: AlgSHA512}); err == nil {
		t.Fatal("buildRenewedDigestsV2 accepted a signature with no signed ds:Manifest references")
	}
}

// TestSgcovBuildRenewedDigestsV2UnknownDigest covers buildRenewedDigestsV2's digest-error branch
// (renewed_digests.go:48): a non-empty but unrecognized DigestMethod passes the first guard yet
// fails the NewSDODigestValue computation, which must propagate.
func TestSgcovBuildRenewedDigestsV2UnknownDigest(t *testing.T) {
	doc := parseDoc(t, `<root><d1 Id="d1">payload</d1></root>`)
	sigEl := sgcovManifestSig(t, doc, ManifestSpec{Id: "mani1", References: []RefSpec{{URI: "#d1"}}})
	if _, err := buildRenewedDigestsV2(etreeDoc(doc), etreeEl(sigEl), &RenewedDigestsSpec{DigestMethod: "urn:sgcov:no-such-digest"}); err == nil {
		t.Fatal("buildRenewedDigestsV2 accepted an unknown DigestMethod algorithm")
	}
}

// TestSgcovBuildRenewedDigestsV2ReferenceInputError covers buildRenewedDigestsV2's
// referenceDigestInput-error branch (renewed_digests.go:45): when a signed manifest's inner
// reference points at a now-missing element, recomputing the detached digest fails and the error
// must propagate (a substitution must not be silently glossed over).
func TestSgcovBuildRenewedDigestsV2ReferenceInputError(t *testing.T) {
	doc := parseDoc(t, `<root><d1 Id="d1">payload</d1></root>`)
	sigEl := sgcovManifestSig(t, doc, ManifestSpec{Id: "mani1", References: []RefSpec{{URI: "#d1"}}})
	// Remove the detached object the manifest reference targets: referenceDigestInput now fails.
	doc.Etree().Root().RemoveChild(doc.Etree().Root().FindElement("d1"))
	if _, err := buildRenewedDigestsV2(etreeDoc(doc), etreeEl(sigEl), &RenewedDigestsSpec{DigestMethod: AlgSHA512}); err == nil {
		t.Fatal("buildRenewedDigestsV2 ignored a manifest reference to a missing detached object")
	}
}

// sgcovManifestRefEl returns the SignedInfo ds:Reference of Type ManifestReferenceType in sigEl,
// i.e. the reference pointing at the signed ds:Manifest.
func sgcovManifestRefEl(t *testing.T, sigEl *Element) *etree.Element {
	t.Helper()
	si := childElem(etreeEl(sigEl), NamespaceDS, elemSignedInfo)
	for _, ref := range childElems(si, NamespaceDS, elemReference) {
		if ref.SelectAttrValue(attrType, "") == ManifestReferenceType {
			return ref
		}
	}
	t.Fatal("no SignedInfo manifest reference found")
	return nil
}

// TestSgcovSignedManifestElementsBadURI covers signedManifestElements's objectReferenceTarget-error
// branch (renewed_digests.go:88): a SignedInfo manifest reference whose URI is not a "#id" reference
// must be rejected, not silently skipped.
func TestSgcovSignedManifestElementsBadURI(t *testing.T) {
	doc := parseDoc(t, `<root><d1 Id="d1">payload</d1></root>`)
	sigEl := sgcovManifestSig(t, doc, ManifestSpec{Id: "mani1", References: []RefSpec{{URI: "#d1"}}})
	// Corrupt the manifest reference URI to a non-"#id" value: objectReferenceTarget must reject it.
	sgcovManifestRefEl(t, sigEl).CreateAttr(attrURI, "not-a-fragment")
	if _, err := signedManifestElements(etreeDoc(doc), etreeEl(sigEl)); err == nil {
		t.Fatal("signedManifestElements accepted a manifest reference with a non-#id URI")
	}
}

// TestSgcovSignedManifestElementsAmbiguousID covers signedManifestElements's resolveID-error branch
// (renewed_digests.go:92): a manifest Id matching MORE than one element (an XML-wrapping risk) must
// be rejected rather than resolving to an attacker-injected element (INV-REF-IS-WHAT-APP-READS).
func TestSgcovSignedManifestElementsAmbiguousID(t *testing.T) {
	doc := parseDoc(t, `<root><d1 Id="d1">payload</d1></root>`)
	sigEl := sgcovManifestSig(t, doc, ManifestSpec{Id: "mani1", References: []RefSpec{{URI: "#d1"}}})
	// Inject a second element bearing the same Id as the signed manifest: resolveID must reject the
	// now-ambiguous dereference.
	dup := doc.Etree().Root().CreateElement("decoy")
	dup.CreateAttr(attrID, "mani1")
	if _, err := signedManifestElements(etreeDoc(doc), etreeEl(sigEl)); err == nil {
		t.Fatal("signedManifestElements resolved an Id matching multiple elements (wrapping risk)")
	}
}
