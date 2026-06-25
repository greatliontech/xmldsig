package xmldsig

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"testing"
)

func epesSigner(t *testing.T, xp *XAdESProperties) (*Signer, *x509.CertPool) {
	t.Helper()
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	return &Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: xp}, rootsOf(ca)
}

func TestXAdESEPESExplicitPolicy(t *testing.T) {
	policyHash := sha256.Sum256([]byte("the signature policy document"))
	pol := &SignaturePolicy{
		Identifier:   "urn:example:policy:v1",
		Description:  "Example policy",
		DigestMethod: AlgSHA256,
		DigestValue:  policyHash[:],
		SPURI:        "https://example.com/policy.pdf",
	}
	signer, roots := epesSigner(t, &XAdESProperties{SignaturePolicy: pol})
	doc := parseDoc(t, `<doc><content>epes</content></doc>`)
	sigEl, err := signer.SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}

	res, err := (&Verifier{Roots: roots}).VerifyXAdES(doc, sigEl)
	if err != nil {
		t.Fatal(err)
	}
	if res.SignaturePolicy == nil {
		t.Fatal("SignaturePolicy not reported")
	}
	if res.SignaturePolicy.Identifier != "urn:example:policy:v1" {
		t.Errorf("policy identifier = %q", res.SignaturePolicy.Identifier)
	}
	if res.SignaturePolicy.DigestMethod != AlgSHA256 || !bytes.Equal(res.SignaturePolicy.DigestValue, policyHash[:]) {
		t.Error("policy hash not reported correctly")
	}
	if res.SignaturePolicy.SPURI != "https://example.com/policy.pdf" {
		t.Errorf("SPURI = %q", res.SignaturePolicy.SPURI)
	}

	// RequireSignaturePolicy: match accepts, mismatch rejects.
	if _, err := (&Verifier{Roots: roots, RequireSignaturePolicy: &SignaturePolicyRequirement{ID: "urn:example:policy:v1"}}).VerifyXAdES(doc, sigEl); err != nil {
		t.Errorf("matching required policy failed: %v", err)
	}
	if _, err := (&Verifier{Roots: roots, RequireSignaturePolicy: &SignaturePolicyRequirement{ID: "urn:other"}}).VerifyXAdES(doc, sigEl); err == nil {
		t.Error("mismatched required policy accepted")
	}
}

func TestXAdESRequiredPolicyRejectsBES(t *testing.T) {
	// A verifier requiring a policy must reject a BES signature (no SignaturePolicyIdentifier).
	signer, roots := epesSigner(t, &XAdESProperties{})
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := signer.SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&Verifier{Roots: roots, RequireSignaturePolicy: &SignaturePolicyRequirement{ID: "urn:x"}}).VerifyXAdES(doc, sigEl); err == nil {
		t.Error("required policy accepted a BES signature with no policy")
	}
}

func TestXAdESSignaturePolicyImplied(t *testing.T) {
	signer, roots := epesSigner(t, &XAdESProperties{SignaturePolicy: &SignaturePolicy{Implied: true}})
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := signer.SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	res, err := (&Verifier{Roots: roots}).VerifyXAdES(doc, sigEl)
	if err != nil {
		t.Fatal(err)
	}
	if res.SignaturePolicy == nil || !res.SignaturePolicy.Implied {
		t.Error("implied policy not reported")
	}
	// An implied policy cannot satisfy a required explicit identifier.
	if _, err := (&Verifier{Roots: roots, RequireSignaturePolicy: &SignaturePolicyRequirement{ID: "urn:x"}}).VerifyXAdES(doc, sigEl); err == nil {
		t.Error("required explicit policy satisfied by an implied policy")
	}
}

func TestXAdESExplicitPolicyValidationErrors(t *testing.T) {
	cases := map[string]*SignaturePolicy{
		"no identifier": {DigestMethod: AlgSHA256, DigestValue: []byte("x")},
		"no hash":       {Identifier: "urn:x"},
	}
	for name, pol := range cases {
		t.Run(name, func(t *testing.T) {
			signer, _ := epesSigner(t, &XAdESProperties{SignaturePolicy: pol})
			doc := parseDoc(t, `<doc>x</doc>`)
			if _, err := signer.SignEnveloped(doc, doc.Root()); err == nil {
				t.Error("invalid explicit policy should error at signing")
			}
		})
	}
}

func TestXAdESSignaturePolicyIsSigned(t *testing.T) {
	// The policy lives inside SignedProperties; tampering it must break core verification.
	pol := &SignaturePolicy{Identifier: "urn:example:policy:v1", DigestMethod: AlgSHA256, DigestValue: []byte("0123456789abcdef")}
	signer, roots := epesSigner(t, &XAdESProperties{SignaturePolicy: pol})
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := signer.SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	qp := findQualifyingProperties(etreeEl(sigEl))
	ssp := xadesChild(xadesChild(qp, "SignedProperties"), "SignedSignatureProperties")
	ident := xadesChild(xadesChild(xadesChild(xadesChild(ssp, "SignaturePolicyIdentifier"), "SignaturePolicyId"), "SigPolicyId"), "Identifier")
	ident.SetText("urn:tampered")
	if _, err := (&Verifier{Roots: roots}).VerifyXAdES(doc, sigEl); err == nil {
		t.Error("tampering the signed signature policy was not detected")
	}
}

func TestXAdESDataObjectProperties(t *testing.T) {
	signer, roots := epesSigner(t, &XAdESProperties{
		DataObjectFormats: []DataObjectFormat{
			{ObjectReference: "#ref1", MimeType: "application/xml", Description: "the invoice"},
		},
		CommitmentTypes: []CommitmentType{
			{Identifier: "http://uri.etsi.org/01903/v1.2.2#ProofOfOrigin", ObjectReferences: []string{"#ref1"}},
		},
	})
	doc := parseDoc(t, `<root><data Id="d1">payload</data></root>`)
	sigEl, err := signer.SignDetached(doc, RefSpec{URI: "#d1", Id: "ref1"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := (&Verifier{Roots: roots}).VerifyXAdES(doc, sigEl)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	sdop := xadesChild(etreeEl(res.SignedProperties), "SignedDataObjectProperties")
	if sdop == nil {
		t.Fatal("SignedDataObjectProperties not present")
	}
	if dof := xadesChild(sdop, "DataObjectFormat"); dof == nil || dof.SelectAttrValue("ObjectReference", "") != "#ref1" {
		t.Error("DataObjectFormat not built correctly")
	}
	if cti := xadesChild(sdop, "CommitmentTypeIndication"); cti == nil {
		t.Error("CommitmentTypeIndication not built")
	}
}

func TestXAdESDataObjectFormatRequiresMimeType(t *testing.T) {
	// MimeType is mandatory: a DataObjectFormat without one must error at signing.
	signer, _ := epesSigner(t, &XAdESProperties{
		DataObjectFormats: []DataObjectFormat{{ObjectReference: "#ref1", Description: "no mime"}},
	})
	doc := parseDoc(t, `<root><data Id="d1">payload</data></root>`)
	if _, err := signer.SignDetached(doc, RefSpec{URI: "#d1", Id: "ref1"}); err == nil {
		t.Error("DataObjectFormat without MimeType should error")
	}
}

func TestXAdESSignaturePolicyTransforms(t *testing.T) {
	// ds:Transforms in SignaturePolicyId round-trips: the verifier reports the transforms the
	// signer declared for hashing the policy document.
	pol := &SignaturePolicy{
		Identifier:   "urn:example:policy:v1",
		Transforms:   []TransformSpec{{Algorithm: AlgExcC14N}},
		DigestMethod: AlgSHA256,
		DigestValue:  []byte("0123456789abcdef0123456789abcdef"),
	}
	signer, roots := epesSigner(t, &XAdESProperties{SignaturePolicy: pol})
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := signer.SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	// The ds:Transforms element must sit strictly between SigPolicyId and SigPolicyHash
	// (XSD sequence order; a wrong position is schema-invalid).
	qp := findQualifyingProperties(etreeEl(sigEl))
	ssp := xadesChild(xadesChild(qp, "SignedProperties"), "SignedSignatureProperties")
	id := xadesChild(xadesChild(ssp, "SignaturePolicyIdentifier"), "SignaturePolicyId")
	var tags []string
	for _, c := range id.ChildElements() {
		tags = append(tags, c.Tag)
	}
	idx := func(tag string) int {
		for i, t := range tags {
			if t == tag {
				return i
			}
		}
		return -1
	}
	if !(idx("SigPolicyId") >= 0 && idx("SigPolicyId") < idx("Transforms") && idx("Transforms") < idx("SigPolicyHash")) {
		t.Fatalf("SignaturePolicyId child order = %v, want SigPolicyId < Transforms < SigPolicyHash", tags)
	}
	res, err := (&Verifier{Roots: roots}).VerifyXAdES(doc, sigEl)
	if err != nil {
		t.Fatal(err)
	}
	if got := res.SignaturePolicy; got == nil || len(got.Transforms) != 1 || got.Transforms[0].Algorithm != AlgExcC14N {
		t.Errorf("policy Transforms = %+v, want one exclusive-c14n transform", got)
	}
}

func TestXAdESCommitmentAllSignedDataObjects(t *testing.T) {
	signer, roots := epesSigner(t, &XAdESProperties{
		CommitmentTypes: []CommitmentType{{Identifier: "urn:commitment:approval"}}, // no refs => AllSignedDataObjects
	})
	doc := parseDoc(t, `<root><data Id="d1">payload</data></root>`)
	sigEl, err := signer.SignDetached(doc, RefSpec{URI: "#d1", Id: "ref1"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := (&Verifier{Roots: roots}).VerifyXAdES(doc, sigEl)
	if err != nil {
		t.Fatal(err)
	}
	cti := xadesChild(xadesChild(etreeEl(res.SignedProperties), "SignedDataObjectProperties"), "CommitmentTypeIndication")
	if cti == nil || xadesChild(cti, "AllSignedDataObjects") == nil {
		t.Error("CommitmentTypeIndication without refs should emit AllSignedDataObjects")
	}
}

func TestXAdESDanglingObjectReferenceRejected(t *testing.T) {
	// A DataObjectFormat whose ObjectReference does not resolve to a signed ds:Reference is
	// malformed; VerifyXAdES must reject it (even though it is signed and core-valid). Both the
	// attribute path (DataObjectFormat/@ObjectReference) and the element-text path
	// (CommitmentTypeIndication/ObjectReference) must be checked.
	cases := map[string]*XAdESProperties{
		"DataObjectFormat": {DataObjectFormats: []DataObjectFormat{{ObjectReference: "#nonexistent", MimeType: "x"}}},
		"CommitmentType":   {CommitmentTypes: []CommitmentType{{Identifier: "urn:c", ObjectReferences: []string{"#nonexistent"}}}},
	}
	for name, xp := range cases {
		t.Run(name, func(t *testing.T) {
			signer, roots := epesSigner(t, xp)
			doc := parseDoc(t, `<root><data Id="d1">payload</data></root>`)
			sigEl, err := signer.SignDetached(doc, RefSpec{URI: "#d1", Id: "ref1"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := (&Verifier{Roots: roots}).Verify(doc, sigEl); err != nil {
				t.Fatalf("core verify should pass: %v", err)
			}
			if _, err := (&Verifier{Roots: roots}).VerifyXAdES(doc, sigEl); err == nil {
				t.Error("dangling ObjectReference was not rejected")
			}
		})
	}
}
