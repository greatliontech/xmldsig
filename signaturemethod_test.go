package xmldsig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"
)

// keyPair holds a matched private/public key for a signature-method round-trip.
type keyPair struct {
	priv crypto.PrivateKey
	pub  crypto.PublicKey
}

func rsaKey(t *testing.T) keyPair {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return keyPair{k, &k.PublicKey}
}

func ecdsaKey(t *testing.T, c elliptic.Curve) keyPair {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return keyPair{k, &k.PublicKey}
}

func ed25519Key(t *testing.T) keyPair {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return keyPair{priv, pub}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	data := []byte("<SignedInfo>canonicalized octets</SignedInfo>")
	cases := []struct {
		name string
		id   AlgorithmID
		key  func(*testing.T) keyPair
	}{
		{"RSA-SHA1", AlgRSASHA1, rsaKey},
		{"RSA-SHA256", AlgRSASHA256, rsaKey},
		{"RSA-SHA512", AlgRSASHA512, rsaKey},
		{"RSAPSS-SHA256", AlgRSAPSSSHA256, rsaKey},
		{"RSAPSS-SHA512", AlgRSAPSSSHA512, rsaKey},
		{"ECDSA-SHA256/P256", AlgECDSASHA256, func(t *testing.T) keyPair { return ecdsaKey(t, elliptic.P256()) }},
		{"ECDSA-SHA384/P384", AlgECDSASHA384, func(t *testing.T) keyPair { return ecdsaKey(t, elliptic.P384()) }},
		{"ECDSA-SHA512/P521", AlgECDSASHA512, func(t *testing.T) keyPair { return ecdsaKey(t, elliptic.P521()) }},
		{"Ed25519", AlgEd25519, ed25519Key},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kp := tc.key(t)
			sig, err := signValue(tc.id, kp.priv, data)
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			if err := verifyValue(tc.id, kp.pub, data, sig); err != nil {
				t.Fatalf("verify valid signature: %v", err)
			}
			// Tampered message must fail with the uniform sentinel (so callers can
			// errors.Is across all schemes — see security.md §6).
			bad := append([]byte{}, data...)
			bad[0] ^= 0xFF
			if err := verifyValue(tc.id, kp.pub, bad, sig); !errors.Is(err, ErrSignatureInvalid) {
				t.Fatalf("tampered data: got %v, want ErrSignatureInvalid", err)
			}
			// Tampered signature must fail with the same sentinel.
			badSig := append([]byte{}, sig...)
			badSig[len(badSig)-1] ^= 0xFF
			if err := verifyValue(tc.id, kp.pub, data, badSig); !errors.Is(err, ErrSignatureInvalid) {
				t.Fatalf("tampered signature: got %v, want ErrSignatureInvalid", err)
			}
		})
	}
}

func TestSignValueRejectsWrongKeyType(t *testing.T) {
	ed := ed25519Key(t)
	if _, err := signValue(AlgRSASHA256, ed.priv, []byte("x")); err == nil {
		t.Fatal("expected error signing with an Ed25519 key under an RSA method")
	}
	rsa := rsaKey(t)
	if _, err := signValue(AlgECDSASHA256, rsa.priv, []byte("x")); err == nil {
		t.Fatal("expected error signing with an RSA key under an ECDSA method")
	}
}

func TestSignValueRejectsUnknownMethod(t *testing.T) {
	// Recognized-but-unserviced methods (DSA: deferred to chunk 8; Ed448: no stdlib
	// support) and a wholly unknown URI must all error cleanly rather than misbehave.
	for _, id := range []AlgorithmID{AlgDSASHA1, AlgDSASHA256, AlgEd448, "urn:made-up"} {
		if _, err := signValue(id, rsaKey(t).priv, []byte("x")); err == nil {
			t.Errorf("signValue(%q) = nil error, want unsupported", id)
		}
		if err := verifyValue(id, ed25519Key(t).pub, []byte("x"), []byte("y")); err == nil {
			t.Errorf("verifyValue(%q) = nil error, want unsupported", id)
		}
	}
}
