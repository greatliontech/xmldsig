package xmldsig

import (
	"crypto"
	"crypto/dsa" //nolint:staticcheck // DSA is verify-only and obsolete, but required by xmldsig-core
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"math/big"
)

// pubkeyAlgo is the asymmetric algorithm family backing a signature method.
type pubkeyAlgo int

const (
	algRSAPKCS1 pubkeyAlgo = iota
	algRSAPSS
	algECDSA
	algEd25519
)

// sigScheme describes how to apply an asymmetric signature method: the prehash (0 for
// the pure EdDSA schemes) and the key family.
type sigScheme struct {
	hash crypto.Hash
	algo pubkeyAlgo
}

// sigSchemes maps recognized asymmetric signature-method URIs to their scheme (used for both
// signing and verifying). DSA is intentionally absent here — it is verify-only and handled
// separately via dsaVerifyHashes/verifyDSA.
var sigSchemes = map[AlgorithmID]sigScheme{
	AlgRSASHA1:   {crypto.SHA1, algRSAPKCS1},
	AlgRSASHA224: {crypto.SHA224, algRSAPKCS1},
	AlgRSASHA256: {crypto.SHA256, algRSAPKCS1},
	AlgRSASHA384: {crypto.SHA384, algRSAPKCS1},
	AlgRSASHA512: {crypto.SHA512, algRSAPKCS1},

	AlgRSAPSSSHA1:   {crypto.SHA1, algRSAPSS},
	AlgRSAPSSSHA224: {crypto.SHA224, algRSAPSS},
	AlgRSAPSSSHA256: {crypto.SHA256, algRSAPSS},
	AlgRSAPSSSHA384: {crypto.SHA384, algRSAPSS},
	AlgRSAPSSSHA512: {crypto.SHA512, algRSAPSS},

	AlgECDSASHA1:   {crypto.SHA1, algECDSA},
	AlgECDSASHA224: {crypto.SHA224, algECDSA},
	AlgECDSASHA256: {crypto.SHA256, algECDSA},
	AlgECDSASHA384: {crypto.SHA384, algECDSA},
	AlgECDSASHA512: {crypto.SHA512, algECDSA},

	AlgEd25519: {0, algEd25519},
}

// prehash returns the digest of data under h, used as the message representative for the
// non-EdDSA schemes.
func prehash(h crypto.Hash, data []byte) ([]byte, error) {
	if !h.Available() {
		return nil, fmt.Errorf("xmldsig: hash %v not linked into binary", h)
	}
	hh := h.New()
	hh.Write(data)
	return hh.Sum(nil), nil
}

// signValue produces the raw SignatureValue octets (pre-base64) for the canonicalized
// SignedInfo octets data, under the asymmetric signature method id.
func signValue(id AlgorithmID, priv crypto.PrivateKey, data []byte) ([]byte, error) {
	if _, ok := macHashes[id]; ok {
		key, ok := priv.([]byte)
		if !ok {
			return nil, keyTypeError(id, "[]byte HMAC key", priv)
		}
		return computeHMAC(id, key, data)
	}
	sc, ok := sigSchemes[id]
	if !ok {
		return nil, fmt.Errorf("xmldsig: unsupported signature method %q for signing", id)
	}
	switch sc.algo {
	case algRSAPKCS1:
		k, ok := priv.(*rsa.PrivateKey)
		if !ok {
			return nil, keyTypeError(id, "*rsa.PrivateKey", priv)
		}
		h, err := prehash(sc.hash, data)
		if err != nil {
			return nil, err
		}
		return rsa.SignPKCS1v15(rand.Reader, k, sc.hash, h)
	case algRSAPSS:
		k, ok := priv.(*rsa.PrivateKey)
		if !ok {
			return nil, keyTypeError(id, "*rsa.PrivateKey", priv)
		}
		h, err := prehash(sc.hash, data)
		if err != nil {
			return nil, err
		}
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: sc.hash}
		return rsa.SignPSS(rand.Reader, k, sc.hash, h, opts)
	case algECDSA:
		k, ok := priv.(*ecdsa.PrivateKey)
		if !ok {
			return nil, keyTypeError(id, "*ecdsa.PrivateKey", priv)
		}
		h, err := prehash(sc.hash, data)
		if err != nil {
			return nil, err
		}
		r, s, err := ecdsa.Sign(rand.Reader, k, h)
		if err != nil {
			return nil, err
		}
		return encodeECDSAP1363(k.Curve, r, s), nil
	case algEd25519:
		k, ok := priv.(ed25519.PrivateKey)
		if !ok {
			return nil, keyTypeError(id, "ed25519.PrivateKey", priv)
		}
		return ed25519.Sign(k, data), nil
	default:
		return nil, fmt.Errorf("xmldsig: unsupported signature method %q for signing", id)
	}
}

// dsaVerifyHashes maps the verify-only DSA signature methods to their prehash.
var dsaVerifyHashes = map[AlgorithmID]crypto.Hash{
	AlgDSASHA1:   crypto.SHA1,
	AlgDSASHA256: crypto.SHA256,
}

// verifyValue checks the raw SignatureValue octets sig over data under method id.
// It returns nil iff the signature is valid.
func verifyValue(id AlgorithmID, pub crypto.PublicKey, data, sig []byte) error {
	if _, ok := macHashes[id]; ok {
		key, ok := pub.([]byte)
		if !ok {
			return keyTypeError(id, "[]byte HMAC key", pub)
		}
		return verifyHMAC(id, key, data, sig)
	}
	if h, ok := dsaVerifyHashes[id]; ok {
		return verifyDSA(h, pub, data, sig)
	}
	sc, ok := sigSchemes[id]
	if !ok {
		return fmt.Errorf("xmldsig: unsupported signature method %q for verification", id)
	}
	switch sc.algo {
	case algRSAPKCS1:
		k, ok := pub.(*rsa.PublicKey)
		if !ok {
			return keyTypeError(id, "*rsa.PublicKey", pub)
		}
		h, err := prehash(sc.hash, data)
		if err != nil {
			return err
		}
		// Map the stdlib mismatch error to the package sentinel so callers can
		// errors.Is(err, ErrSignatureInvalid) uniformly and no algorithm detail leaks
		// (docs/specs/security.md §6).
		if rsa.VerifyPKCS1v15(k, sc.hash, h, sig) != nil {
			return ErrSignatureInvalid
		}
		return nil
	case algRSAPSS:
		k, ok := pub.(*rsa.PublicKey)
		if !ok {
			return keyTypeError(id, "*rsa.PublicKey", pub)
		}
		h, err := prehash(sc.hash, data)
		if err != nil {
			return err
		}
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: sc.hash}
		if rsa.VerifyPSS(k, sc.hash, h, sig, opts) != nil {
			return ErrSignatureInvalid
		}
		return nil
	case algECDSA:
		k, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return keyTypeError(id, "*ecdsa.PublicKey", pub)
		}
		h, err := prehash(sc.hash, data)
		if err != nil {
			return err
		}
		r, s, err := decodeECDSAP1363(k.Curve, sig)
		if err != nil {
			return err
		}
		if !ecdsa.Verify(k, h, r, s) {
			return ErrSignatureInvalid
		}
		return nil
	case algEd25519:
		k, ok := pub.(ed25519.PublicKey)
		if !ok {
			return keyTypeError(id, "ed25519.PublicKey", pub)
		}
		if !ed25519.Verify(k, data, sig) {
			return ErrSignatureInvalid
		}
		return nil
	default:
		return fmt.Errorf("xmldsig: unsupported signature method %q for verification", id)
	}
}

func keyTypeError(id AlgorithmID, want string, got any) error {
	return fmt.Errorf("xmldsig: signature method %q requires %s, got %T", id, want, got)
}

// verifyDSA checks a DSA signature (verify-only). The XML-DSig DSA SignatureValue is the
// fixed-width r‖s concatenation, each component sized to the subgroup order q (so a 1024/160
// DSA signature is 40 octets); it is split in half and verified with dsa.Verify.
func verifyDSA(h crypto.Hash, pub crypto.PublicKey, data, sig []byte) error {
	k, ok := pub.(*dsa.PublicKey)
	if !ok {
		return keyTypeError(AlgDSASHA1, "*dsa.PublicKey", pub)
	}
	hashed, err := prehash(h, data)
	if err != nil {
		return err
	}
	if len(sig)%2 != 0 || len(sig) == 0 {
		return fmt.Errorf("xmldsig: DSA signature length %d is not a non-zero even number", len(sig))
	}
	half := len(sig) / 2
	r := new(big.Int).SetBytes(sig[:half])
	s := new(big.Int).SetBytes(sig[half:])
	if !dsa.Verify(k, hashed, r, s) {
		return ErrSignatureInvalid
	}
	return nil
}
