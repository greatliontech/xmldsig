package xmldsig

import (
	"crypto/elliptic"
	"fmt"
	"math/big"
)

// XML-DSig encodes an ECDSA SignatureValue as the concatenation of the two octet
// streams that result from the fixed-width big-endian encoding of r and s (IEEE P1363 /
// RFC 4050), NOT as an ASN.1 DER SEQUENCE. Each component is left-zero-padded to the
// curve's coordinate byte length, so the total length is 2*coordLen
// (P-256→64, P-384→96, P-521→132). This is INV-ECDSA-P1363.

// coordByteLen is the fixed width, in octets, of one curve coordinate.
func coordByteLen(curve elliptic.Curve) int {
	return (curve.Params().BitSize + 7) / 8
}

// encodeECDSAP1363 encodes (r, s) as the fixed-width r‖s octet stream for curve.
func encodeECDSAP1363(curve elliptic.Curve, r, s *big.Int) []byte {
	n := coordByteLen(curve)
	out := make([]byte, 2*n)
	r.FillBytes(out[:n])
	s.FillBytes(out[n:])
	return out
}

// decodeECDSAP1363 splits a fixed-width r‖s SignatureValue for curve back into (r, s).
// The signature length must be exactly 2*coordLen for the curve; any other length
// (notably an ASN.1 DER encoding) is rejected rather than guessed at.
func decodeECDSAP1363(curve elliptic.Curve, sig []byte) (r, s *big.Int, err error) {
	n := coordByteLen(curve)
	if len(sig) != 2*n {
		return nil, nil, fmt.Errorf("xmldsig: ECDSA signature length %d, want %d (2*%d-byte coords for %s)",
			len(sig), 2*n, n, curve.Params().Name)
	}
	r = new(big.Int).SetBytes(sig[:n])
	s = new(big.Int).SetBytes(sig[n:])
	return r, s, nil
}
