package xmldsig

import (
	"encoding/hex"
	"testing"
)

func TestDigestHashesAvailable(t *testing.T) {
	for id, h := range digestHashes {
		if !h.Available() {
			t.Errorf("digest %q -> %v not available", id, h)
		}
	}
}

func TestSignatureSchemeHashesAvailable(t *testing.T) {
	for id, sc := range sigSchemes {
		if sc.algo == algEd25519 {
			if sc.hash != 0 {
				t.Errorf("%q: EdDSA scheme must not declare a prehash", id)
			}
			continue
		}
		if !sc.hash.Available() {
			t.Errorf("signature method %q -> hash %v not available", id, sc.hash)
		}
	}
}

func TestDigestKnownVector(t *testing.T) {
	// SHA-256("abc") — FIPS 180-4 example.
	got, err := digest(AlgSHA256, []byte("abc"))
	if err != nil {
		t.Fatal(err)
	}
	want := "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if hex.EncodeToString(got) != want {
		t.Fatalf("SHA-256(abc) = %x, want %s", got, want)
	}
	if _, err := digest("urn:unknown-digest", []byte("abc")); err == nil {
		t.Fatal("expected unknown digest algorithm to error")
	}
}

// TestNoDuplicateAlgorithmURIs guards against a copy-paste collision where two distinct
// algorithm constants accidentally share a URI string.
func TestNoDuplicateAlgorithmURIs(t *testing.T) {
	named := map[AlgorithmID]string{
		AlgC14N10: "AlgC14N10", AlgC14N10WithComments: "AlgC14N10WithComments",
		AlgC14N11: "AlgC14N11", AlgC14N11WithComments: "AlgC14N11WithComments",
		AlgExcC14N: "AlgExcC14N", AlgExcC14NWithComments: "AlgExcC14NWithComments",
		AlgEnvelopedSignature: "AlgEnvelopedSignature", AlgBase64: "AlgBase64",
		AlgXPath: "AlgXPath", AlgXPathFilter2: "AlgXPathFilter2", AlgXSLT: "AlgXSLT",
		AlgSHA1: "AlgSHA1", AlgSHA224: "AlgSHA224", AlgSHA256: "AlgSHA256",
		AlgSHA384: "AlgSHA384", AlgSHA512: "AlgSHA512",
		AlgRSASHA1: "AlgRSASHA1", AlgRSASHA224: "AlgRSASHA224", AlgRSASHA256: "AlgRSASHA256",
		AlgRSASHA384: "AlgRSASHA384", AlgRSASHA512: "AlgRSASHA512",
		AlgRSAPSSSHA1: "AlgRSAPSSSHA1", AlgRSAPSSSHA224: "AlgRSAPSSSHA224",
		AlgRSAPSSSHA256: "AlgRSAPSSSHA256", AlgRSAPSSSHA384: "AlgRSAPSSSHA384",
		AlgRSAPSSSHA512: "AlgRSAPSSSHA512",
		AlgECDSASHA1:    "AlgECDSASHA1", AlgECDSASHA224: "AlgECDSASHA224",
		AlgECDSASHA256: "AlgECDSASHA256", AlgECDSASHA384: "AlgECDSASHA384",
		AlgECDSASHA512: "AlgECDSASHA512",
		AlgEd25519:     "AlgEd25519", AlgEd448: "AlgEd448",
		AlgDSASHA1: "AlgDSASHA1", AlgDSASHA256: "AlgDSASHA256",
		AlgHMACSHA1: "AlgHMACSHA1", AlgHMACSHA224: "AlgHMACSHA224",
		AlgHMACSHA256: "AlgHMACSHA256", AlgHMACSHA384: "AlgHMACSHA384",
		AlgHMACSHA512: "AlgHMACSHA512",
	}
	// The map literal above would silently drop a key on a duplicate URI, so a smaller
	// len than the number of distinct constants reveals a collision.
	const distinctConstants = 40
	if len(named) != distinctConstants {
		t.Fatalf("algorithm URI map has %d entries, want %d — duplicate URI string among constants",
			len(named), distinctConstants)
	}
}
