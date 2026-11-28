package xmldsig

import (
	"crypto"
	"crypto/hmac"
	"fmt"
)

// macHashes maps each recognized HMAC signature-method URI to its underlying hash.
// An HMAC authenticates the message under a shared secret only; it never establishes
// signer identity (docs/specs/security.md §4).
var macHashes = map[AlgorithmID]crypto.Hash{
	AlgHMACSHA1:   crypto.SHA1,
	AlgHMACSHA224: crypto.SHA224,
	AlgHMACSHA256: crypto.SHA256,
	AlgHMACSHA384: crypto.SHA384,
	AlgHMACSHA512: crypto.SHA512,
}

// computeHMAC returns the MAC over data for HMAC method id using the shared key.
func computeHMAC(id AlgorithmID, key, data []byte) ([]byte, error) {
	h, ok := macHashes[id]
	if !ok {
		return nil, fmt.Errorf("xmldsig: unsupported MAC method %q", id)
	}
	if !h.Available() {
		return nil, fmt.Errorf("xmldsig: hash for %q not linked into binary", id)
	}
	m := hmac.New(h.New, key)
	m.Write(data)
	return m.Sum(nil), nil
}

// verifyHMAC reports whether mac is the correct MAC over data for method id and key,
// using a constant-time comparison.
func verifyHMAC(id AlgorithmID, key, data, mac []byte) error {
	expected, err := computeHMAC(id, key, data)
	if err != nil {
		return err
	}
	if !hmac.Equal(mac, expected) {
		return ErrSignatureInvalid
	}
	return nil
}
