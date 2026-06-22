package xmldsig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"math/big"
	"testing"
)

func TestEncodeECDSAP1363FixedWidthPadding(t *testing.T) {
	// r=1, s=2 on P-256: each component must be left-zero-padded to 32 octets,
	// total 64 octets, big-endian — never a variable-width DER integer.
	got := encodeECDSAP1363(elliptic.P256(), big.NewInt(1), big.NewInt(2))
	if len(got) != 64 {
		t.Fatalf("length = %d, want 64", len(got))
	}
	want := make([]byte, 64)
	want[31] = 1
	want[63] = 2
	if !bytes.Equal(got, want) {
		t.Fatalf("encoding = %x, want %x", got, want)
	}
}

func TestECDSAP1363RoundTrip(t *testing.T) {
	curves := []struct {
		name     string
		curve    elliptic.Curve
		coordLen int
	}{
		{"P-256", elliptic.P256(), 32},
		{"P-384", elliptic.P384(), 48},
		{"P-521", elliptic.P521(), 66},
	}
	for _, c := range curves {
		t.Run(c.name, func(t *testing.T) {
			if got := coordByteLen(c.curve); got != c.coordLen {
				t.Fatalf("coordByteLen = %d, want %d", got, c.coordLen)
			}
			priv, err := ecdsa.GenerateKey(c.curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			h := sha256.Sum256([]byte("message to sign"))
			r, s, err := ecdsa.Sign(rand.Reader, priv, h[:])
			if err != nil {
				t.Fatal(err)
			}
			enc := encodeECDSAP1363(c.curve, r, s)
			if len(enc) != 2*c.coordLen {
				t.Fatalf("encoded length = %d, want %d", len(enc), 2*c.coordLen)
			}
			gotR, gotS, err := decodeECDSAP1363(c.curve, enc)
			if err != nil {
				t.Fatal(err)
			}
			if gotR.Cmp(r) != 0 || gotS.Cmp(s) != 0 {
				t.Fatalf("round-trip mismatch: (%v,%v) != (%v,%v)", gotR, gotS, r, s)
			}
			if !ecdsa.Verify(&priv.PublicKey, h[:], gotR, gotS) {
				t.Fatal("decoded (r,s) failed to verify")
			}
		})
	}
}

func TestDecodeECDSAP1363RejectsWrongLength(t *testing.T) {
	// A DER-encoded ECDSA signature is variable length and must be rejected — this is
	// the interop trap INV-ECDSA-P1363 guards against.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte("x"))
	der, err := ecdsa.SignASN1(rand.Reader, priv, h[:])
	if err != nil {
		t.Fatal(err)
	}
	// A 64-byte string is by definition a valid P1363 P-256 signature, so the test is
	// only meaningful when the DER form is not coincidentally 64 bytes — assert that as
	// a precondition, then require rejection unconditionally.
	if len(der) == 64 {
		t.Skipf("DER signature coincidentally %d bytes; P1363/DER are ambiguous at this length", len(der))
	}
	if _, _, err := decodeECDSAP1363(elliptic.P256(), der); err == nil {
		t.Fatalf("decode accepted %d-byte DER signature, want rejection", len(der))
	}
	for _, n := range []int{0, 63, 65, 32, 128} {
		if _, _, err := decodeECDSAP1363(elliptic.P256(), make([]byte, n)); err == nil {
			t.Errorf("decode accepted %d-byte signature, want rejection", n)
		}
	}
}
