package xmldsig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
)

// pvcovSig wraps the given objects fragment in a minimal but structurally-valid ds:Signature
// so ParseSignature reaches parseObject. The SignedInfo itself is the smallest accepted form
// (one Reference); only the trailing objects vary.
func pvcovSig(objects string) string {
	return `<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">` +
		`<SignedInfo>` +
		`<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>` +
		`<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>` +
		`<Reference URI="#data"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>YWJj</DigestValue></Reference>` +
		`</SignedInfo>` +
		`<SignatureValue>ZGVm</SignatureValue>` +
		objects +
		`</Signature>`
}

// TestPVCovParseObjectManifestRefErrors drives the error-return paths inside parseObject's
// Manifest -> Reference loop. A malformed Manifest Reference (missing/duplicate DigestMethod
// or DigestValue, or invalid base64) must abort parsing of the whole signature, not be
// silently dropped: a forged Object/Manifest must never parse as if well-formed.
func TestPVCovParseObjectManifestRefErrors(t *testing.T) {
	cases := map[string]string{
		// Manifest Reference missing DigestMethod -> requireSingle fails.
		"manifest ref missing DigestMethod": `<Object><Manifest>` +
			`<Reference URI="#x"><DigestValue>YWJj</DigestValue></Reference>` +
			`</Manifest></Object>`,
		// Manifest Reference missing DigestValue -> requireSingle fails.
		"manifest ref missing DigestValue": `<Object><Manifest>` +
			`<Reference URI="#x"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/></Reference>` +
			`</Manifest></Object>`,
		// Two DigestMethod in a Manifest Reference -> requireSingle rejects cardinality.
		"manifest ref two DigestMethod": `<Object><Manifest>` +
			`<Reference URI="#x"><DigestMethod Algorithm="a"/><DigestMethod Algorithm="b"/><DigestValue>YWJj</DigestValue></Reference>` +
			`</Manifest></Object>`,
		// Invalid base64 in a Manifest Reference DigestValue -> decodeBase64 fails.
		"manifest ref bad base64 digest": `<Object><Manifest>` +
			`<Reference URI="#x"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>!!!not-base64!!!</DigestValue></Reference>` +
			`</Manifest></Object>`,
	}
	for name, objects := range cases {
		t.Run(name, func(t *testing.T) {
			doc := mustParse(t, pvcovSig(objects))
			sig, err := ParseSignature(doc.Root())
			if err == nil {
				t.Fatalf("expected error for malformed manifest reference, got sig=%+v", sig)
			}
		})
	}
}

// TestPVCovParseObjectSignatureProperties covers the SignatureProperties / SignatureProperty
// loop of parseObject (untouched by the sample signature). Targets, Ids and the nesting must
// be carried through verbatim.
func TestPVCovParseObjectSignatureProperties(t *testing.T) {
	objects := `<Object Id="obj1">` +
		`<SignatureProperties Id="sps1">` +
		`<SignatureProperty Id="sp1" Target="#sig"><foo/></SignatureProperty>` +
		`<SignatureProperty Id="sp2" Target="#sig2"/>` +
		`</SignatureProperties>` +
		`</Object>`
	doc := mustParse(t, pvcovSig(objects))
	sig, err := ParseSignature(doc.Root())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(sig.Objects) != 1 {
		t.Fatalf("objects = %d, want 1", len(sig.Objects))
	}
	obj := sig.Objects[0]
	if obj.Id != "obj1" {
		t.Errorf("object Id = %q, want obj1", obj.Id)
	}
	if len(obj.SignatureProperties) != 1 {
		t.Fatalf("SignatureProperties = %d, want 1", len(obj.SignatureProperties))
	}
	sps := obj.SignatureProperties[0]
	if sps.Id != "sps1" {
		t.Errorf("SignatureProperties Id = %q, want sps1", sps.Id)
	}
	if len(sps.Properties) != 2 {
		t.Fatalf("Properties = %d, want 2", len(sps.Properties))
	}
	if sps.Properties[0].Id != "sp1" || sps.Properties[0].Target != "#sig" {
		t.Errorf("property[0] = {Id:%q Target:%q}, want {sp1 #sig}", sps.Properties[0].Id, sps.Properties[0].Target)
	}
	if sps.Properties[1].Id != "sp2" || sps.Properties[1].Target != "#sig2" {
		t.Errorf("property[1] = {Id:%q Target:%q}, want {sp2 #sig2}", sps.Properties[1].Id, sps.Properties[1].Target)
	}
}

// TestPVCovCheckKeyStrength exercises every branch of checkKeyStrength: the policy-disabled
// fast path (MinRSABits <= 0), an RSA key below the minimum (must be rejected — a too-weak
// signing key is a security defect, never silently accepted), an RSA key meeting the minimum,
// and a non-RSA key type (no Size() method -> the strength check does not apply).
func TestPVCovCheckKeyStrength(t *testing.T) {
	rsa1024, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		pub     crypto.PublicKey
		policy  Policy
		wantErr bool
	}{
		// MinRSABits <= 0 disables the check entirely: even a 1024-bit key passes.
		{"disabled zero, weak key", &rsa1024.PublicKey, Policy{MinRSABits: 0}, false},
		{"disabled negative, weak key", &rsa1024.PublicKey, Policy{MinRSABits: -1}, false},
		// Enabled minimum: 1024 < 2048 -> rejected.
		{"rsa below minimum", &rsa1024.PublicKey, Policy{MinRSABits: 2048}, true},
		// Boundary: exactly at the minimum is accepted (not <).
		{"rsa at minimum", &rsa2048.PublicKey, Policy{MinRSABits: 2048}, false},
		{"rsa above minimum", &rsa2048.PublicKey, Policy{MinRSABits: 1024}, false},
		// ECDSA public key has no Size() int method -> strength check does not apply.
		{"ecdsa not size-bearing", &ec.PublicKey, Policy{MinRSABits: 4096}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkKeyStrength(tc.pub, tc.policy)
			if tc.wantErr && err == nil {
				t.Fatalf("checkKeyStrength accepted a key it must reject (policy=%+v)", tc.policy)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("checkKeyStrength rejected an acceptable key: %v", err)
			}
			if tc.wantErr && !strings.Contains(err.Error(), "below policy minimum") {
				t.Errorf("error = %q, want mention of policy minimum", err)
			}
		})
	}
}
