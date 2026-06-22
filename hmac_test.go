package xmldsig

import "testing"

func TestHMACRoundTrip(t *testing.T) {
	key := []byte("shared-secret-key")
	data := []byte("<SignedInfo>canonicalized octets</SignedInfo>")
	for _, id := range []AlgorithmID{AlgHMACSHA1, AlgHMACSHA256, AlgHMACSHA384, AlgHMACSHA512} {
		t.Run(string(id), func(t *testing.T) {
			mac, err := computeHMAC(id, key, data)
			if err != nil {
				t.Fatalf("compute: %v", err)
			}
			if err := verifyHMAC(id, key, data, mac); err != nil {
				t.Fatalf("verify valid MAC: %v", err)
			}
			// Wrong key fails.
			if err := verifyHMAC(id, []byte("other-key"), data, mac); err == nil {
				t.Fatal("verify accepted MAC under wrong key")
			}
			// Tampered data fails.
			bad := append([]byte{}, data...)
			bad[0] ^= 0xFF
			if err := verifyHMAC(id, key, bad, mac); err == nil {
				t.Fatal("verify accepted MAC over tampered data")
			}
		})
	}
}

func TestHMACUnknownMethod(t *testing.T) {
	if _, err := computeHMAC("urn:not-an-hmac", []byte("k"), []byte("d")); err == nil {
		t.Fatal("expected unknown HMAC method to error")
	}
}
