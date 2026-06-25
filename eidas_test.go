package xmldsig

import (
	"errors"
	"testing"
)

// TestEIDASPolicy pins the preset: it enables both enveloped-XPath idioms the EU stacks emit (so a
// DSS / AutoFirma enveloped signature passes the algorithm gate) while keeping the strict default
// posture for everything else (so it can never be a backdoor for SHA-1, DSA, or a weak RSA key).
func TestEIDASPolicy(t *testing.T) {
	p := EIDASPolicy()
	if !p.Transform[AlgXPath] || !p.Transform[AlgXPathFilter2] {
		t.Fatal("EIDASPolicy must allow the XPath and XPath Filter 2.0 transforms")
	}
	d := DefaultPolicy()
	if p.Digest[AlgSHA1] || p.Signature[AlgRSASHA1] || p.MinRSABits != d.MinRSABits {
		t.Error("EIDASPolicy must keep the strict default algorithm posture (no SHA-1, same RSA floor)")
	}

	// A reference carrying the DSS Filter 2.0 idiom passes the gate under EIDASPolicy but is refused by
	// the strict default (which does not opt into XPath). checkAlgorithms only polices the allow-list;
	// the idiom's bounded recognition is enforced later in applyTransform (tested separately).
	si := &SignedInfo{
		CanonicalizationMethod: AlgExcC14N, SignatureMethod: AlgRSASHA256,
		References: []*Reference{{
			DigestMethod: AlgSHA256, HasURI: true, URI: "",
			Transforms: []Transform{{Algorithm: AlgEnvelopedSignature}, {Algorithm: AlgXPathFilter2}},
		}},
	}
	v := &Verifier{}
	if err := v.checkAlgorithms(si, EIDASPolicy()); err != nil {
		t.Errorf("EIDASPolicy rejected a Filter 2.0 idiom reference: %v", err)
	}
	if err := v.checkAlgorithms(si, DefaultPolicy()); !errors.Is(err, ErrAlgorithmNotAllowed) {
		t.Errorf("DefaultPolicy must refuse the XPath Filter 2.0 transform, got %v", err)
	}
}
