package xmldsig

import (
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestSignatureInteropOpenSSL is a cross-implementation interop check: for each asymmetric signature
// method, the library signs a document, and an INDEPENDENT crypto stack (openssl) verifies the
// resulting ds:SignatureValue over the library's own canonicalized ds:SignedInfo. This proves the
// library emits standard-conformant signature encodings — in particular the two well-known XML-DSig
// interop traps, the ECDSA P1363 fixed-width r‖s concatenation (INV-ECDSA-P1363, which openssl reads
// only after it is re-encoded to ASN.1 DER) and the RSA-PSS salt-length/MGF parameters. Skipped when
// openssl is unavailable, so the suite stays portable (mirrors the xmllint c14n differential).
func TestSignatureInteropOpenSSL(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed; skipping signature interop check")
	}

	cases := []struct {
		name   string
		method AlgorithmID
		key    func(t *testing.T) keyPair
		// verify runs openssl to check sig over data under pub (PKIX-PEM file path); returns its output.
		verify func(t *testing.T, dir, pubPEM, dataFile string, sig []byte) (string, error)
	}{
		{
			name: "rsa-pkcs1-sha256", method: AlgRSASHA256, key: rsaKey,
			verify: opensslDgstVerify(openssl, "-sha256"),
		},
		{
			name: "rsa-pss-sha256", method: AlgRSAPSSSHA256, key: rsaKey,
			verify: opensslDgstVerify(openssl, "-sha256", "-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:-1"),
		},
		{
			name:   "ecdsa-p256-sha256",
			method: AlgECDSASHA256,
			key:    func(t *testing.T) keyPair { return ecdsaKey(t, elliptic.P256()) },
			verify: func(t *testing.T, dir, pubPEM, dataFile string, sig []byte) (string, error) {
				// openssl wants ASN.1 DER; the library emits P1363 r‖s. Re-encode before verifying.
				return opensslDgstVerify(openssl, "-sha256")(t, dir, pubPEM, dataFile, p1363ToDER(t, sig))
			},
		},
		{
			name:   "ecdsa-p384-sha384",
			method: AlgECDSASHA384,
			key:    func(t *testing.T) keyPair { return ecdsaKey(t, elliptic.P384()) },
			verify: func(t *testing.T, dir, pubPEM, dataFile string, sig []byte) (string, error) {
				return opensslDgstVerify(openssl, "-sha384")(t, dir, pubPEM, dataFile, p1363ToDER(t, sig))
			},
		},
		{
			name: "ed25519", method: AlgEd25519, key: ed25519Key,
			verify: func(t *testing.T, dir, pubPEM, dataFile string, sig []byte) (string, error) {
				// Pure EdDSA: no prehash, verify the raw message with pkeyutl -rawin.
				sigFile := writeFile(t, dir, "sig.bin", sig)
				out, err := exec.Command(openssl, "pkeyutl", "-verify", "-pubin", "-inkey", pubPEM,
					"-rawin", "-in", dataFile, "-sigfile", sigFile).CombinedOutput()
				return string(out), err
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kp := tc.key(t)
			doc := parseDoc(t, `<doc><content>interop</content></doc>`)
			sigEl, err := (&Signer{Key: kp.priv, SignatureMethod: tc.method, Canonicalization: AlgExcC14N}).
				SignEnveloped(doc, doc.Root())
			if err != nil {
				t.Fatal(err)
			}
			sig, err := ParseSignature(sigEl)
			if err != nil {
				t.Fatal(err)
			}
			// The exact octets the SignatureValue is computed over (what the verifier recomputes).
			signed, err := canonicalizeNodeSet(&nodeSet{doc: etreeDoc(doc), apex: sig.SignedInfo.el}, sig.SignedInfo.CanonicalizationMethod, sig.SignedInfo.C14NInclusivePrefixes)
			if err != nil {
				t.Fatal(err)
			}

			dir := t.TempDir()
			der, err := x509.MarshalPKIXPublicKey(kp.pub)
			if err != nil {
				t.Fatal(err)
			}
			pubPEM := writeFile(t, dir, "pub.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
			dataFile := writeFile(t, dir, "signedinfo.bin", signed)

			out, err := tc.verify(t, dir, pubPEM, dataFile, sig.SignatureValue)
			if err != nil {
				t.Fatalf("openssl rejected the library's %s signature: %v\n%s", tc.name, err, out)
			}
		})
	}
}

// opensslDgstVerify returns a verify func using `openssl dgst <args> -verify`.
func opensslDgstVerify(openssl string, args ...string) func(t *testing.T, dir, pubPEM, dataFile string, sig []byte) (string, error) {
	return func(t *testing.T, dir, pubPEM, dataFile string, sig []byte) (string, error) {
		sigFile := writeFile(t, dir, "sig.bin", sig)
		full := append([]string{"dgst"}, args...)
		full = append(full, "-verify", pubPEM, "-signature", sigFile, dataFile)
		out, err := exec.Command(openssl, full...).CombinedOutput()
		return string(out), err
	}
}

// p1363ToDER re-encodes a fixed-width r‖s ECDSA signature as an ASN.1 DER SEQUENCE { r, s }.
func p1363ToDER(t *testing.T, sig []byte) []byte {
	t.Helper()
	if len(sig)%2 != 0 || len(sig) == 0 {
		t.Fatalf("P1363 signature length %d is not a non-zero even number", len(sig))
	}
	half := len(sig) / 2
	der, err := asn1.Marshal(struct{ R, S *big.Int }{
		new(big.Int).SetBytes(sig[:half]),
		new(big.Int).SetBytes(sig[half:]),
	})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func writeFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
