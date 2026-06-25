package xmldsig

import (
	"crypto/x509"
	"reflect"
	"testing"
)

func TestIndicationString(t *testing.T) {
	for ind, want := range map[Indication]string{
		Passed:        "TOTAL-PASSED",
		Failed:        "TOTAL-FAILED",
		Indeterminate: "INDETERMINATE",
	} {
		if got := ind.String(); got != want {
			t.Errorf("Indication(%d).String() = %q, want %q", int(ind), got, want)
		}
	}
	// SAFETY: an unknown/uninitialised Indication must read as INDETERMINATE — never TOTAL-PASSED.
	if got := Indication(42).String(); got != "INDETERMINATE" {
		t.Errorf("unknown Indication.String() = %q, want INDETERMINATE (fail-safe)", got)
	}
}

func TestSubIndicationStringCompleteAndUnique(t *testing.T) {
	// NoSubIndication (the zero value) stringifies to empty.
	if got := NoSubIndication.String(); got != "" {
		t.Errorf("NoSubIndication.String() = %q, want empty", got)
	}
	// Every defined sub-indication has a NON-EMPTY, UNIQUE string (a collision would mislead diagnostics,
	// e.g. REVOKED_NO_POE reported where REVOKED_CA_NO_POE is meant).
	seen := map[string]SubIndication{}
	for s := FormatFailure; s <= TimestampOrderFailure; s++ {
		str := s.String()
		if str == "" {
			t.Errorf("SubIndication(%d) has no string", int(s))
			continue
		}
		if prev, dup := seen[str]; dup {
			t.Errorf("SubIndication(%d) and SubIndication(%d) both stringify to %q", int(prev), int(s), str)
		}
		seen[str] = s
	}
	// An out-of-range value falls through to the empty default.
	if got := SubIndication(9999).String(); got != "" {
		t.Errorf("out-of-range SubIndication.String() = %q, want empty", got)
	}
}

func TestSignatureAlgorithmURIs(t *testing.T) {
	// Each x509 signature algorithm maps to [signatureAlgURI, digestAlgURI] (or just the URI for Ed25519).
	// A table pins every branch against copy-paste errors (e.g. SHA384 mapping to the SHA256 digest).
	cases := []struct {
		sa   x509.SignatureAlgorithm
		want []AlgorithmID
	}{
		{x509.SHA1WithRSA, []AlgorithmID{AlgRSASHA1, AlgSHA1}},
		{x509.SHA256WithRSA, []AlgorithmID{AlgRSASHA256, AlgSHA256}},
		{x509.SHA384WithRSA, []AlgorithmID{AlgRSASHA384, AlgSHA384}},
		{x509.SHA512WithRSA, []AlgorithmID{AlgRSASHA512, AlgSHA512}},
		{x509.SHA256WithRSAPSS, []AlgorithmID{AlgRSAPSSSHA256, AlgSHA256}},
		{x509.SHA384WithRSAPSS, []AlgorithmID{AlgRSAPSSSHA384, AlgSHA384}},
		{x509.SHA512WithRSAPSS, []AlgorithmID{AlgRSAPSSSHA512, AlgSHA512}},
		{x509.ECDSAWithSHA1, []AlgorithmID{AlgECDSASHA1, AlgSHA1}},
		{x509.ECDSAWithSHA256, []AlgorithmID{AlgECDSASHA256, AlgSHA256}},
		{x509.ECDSAWithSHA384, []AlgorithmID{AlgECDSASHA384, AlgSHA384}},
		{x509.ECDSAWithSHA512, []AlgorithmID{AlgECDSASHA512, AlgSHA512}},
		{x509.PureEd25519, []AlgorithmID{AlgEd25519}},
		{x509.DSAWithSHA1, []AlgorithmID{AlgDSASHA1, AlgSHA1}},
		{x509.DSAWithSHA256, []AlgorithmID{AlgDSASHA256, AlgSHA256}},
	}
	for _, tc := range cases {
		if got := signatureAlgorithmURIs(tc.sa); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("signatureAlgorithmURIs(%v) = %v, want %v", tc.sa, got, tc.want)
		}
	}
	if got := signatureAlgorithmURIs(x509.UnknownSignatureAlgorithm); got != nil {
		t.Errorf("unknown signature algorithm must map to nil, got %v", got)
	}
}

func TestParseEntryPoint(t *testing.T) {
	doc, err := Parse([]byte(`<root><child>x</child></root>`))
	if err != nil {
		t.Fatalf("Parse(valid) error: %v", err)
	}
	if doc.Root() == nil || doc.Root().Tag() != "root" {
		t.Fatalf("Parse(valid) root = %v, want <root>", doc.Root())
	}
	if _, err := Parse([]byte(`<root><child></root>`)); err == nil {
		t.Error("Parse(malformed) must return an error")
	}
	// SECURITY: a DOCTYPE/DTD is rejected by default (XXE-surface elimination).
	if _, err := Parse([]byte(`<!DOCTYPE root [<!ENTITY x "y">]><root/>`)); err == nil {
		t.Error("Parse must reject a DOCTYPE/DTD by default (XXE surface)")
	}
}
