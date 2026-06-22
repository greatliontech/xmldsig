package xmldsig

import (
	"crypto"
	_ "crypto/sha1"   // register SHA-1 for crypto.Hash.New
	_ "crypto/sha256" // register SHA-224/256
	_ "crypto/sha512" // register SHA-384/512
	"fmt"
)

// digestHashes maps each recognized digest-algorithm URI to its crypto.Hash.
var digestHashes = map[AlgorithmID]crypto.Hash{
	AlgSHA1:   crypto.SHA1,
	AlgSHA224: crypto.SHA224,
	AlgSHA256: crypto.SHA256,
	AlgSHA384: crypto.SHA384,
	AlgSHA512: crypto.SHA512,
}

// digestHash returns the crypto.Hash for a digest-algorithm URI.
func digestHash(id AlgorithmID) (crypto.Hash, bool) {
	h, ok := digestHashes[id]
	return h, ok
}

// digest computes the message digest of data under the given digest-algorithm URI.
func digest(id AlgorithmID, data []byte) ([]byte, error) {
	h, ok := digestHash(id)
	if !ok {
		return nil, fmt.Errorf("xmldsig: unknown digest algorithm %q", id)
	}
	if !h.Available() {
		return nil, fmt.Errorf("xmldsig: digest algorithm %q (%v) not linked into binary", id, h)
	}
	hh := h.New()
	hh.Write(data)
	return hh.Sum(nil), nil
}
