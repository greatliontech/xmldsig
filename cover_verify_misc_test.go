package xmldsig

import (
	"crypto"
	"crypto/dsa" //nolint:staticcheck // verify-only DSA, exercised for key pinning component compare
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/beevik/etree"
)

// --- signaturemethod.go: prehash unavailable-hash guard (line 58, 59-61) ---

// vmcovUnlinkedHash is a hash whose implementation is intentionally not imported into the test
// binary, so Available() is false. crypto.MD4 is registered only via golang.org/x/crypto/md4,
// which this package does not import.
const vmcovUnlinkedHash = crypto.MD4

func TestVmcovPrehashRejectsUnlinkedHash(t *testing.T) {
	if vmcovUnlinkedHash.Available() {
		t.Skip("MD4 unexpectedly linked into the binary; choose another unlinked hash")
	}
	if _, err := prehash(vmcovUnlinkedHash, []byte("x")); err == nil {
		t.Fatal("prehash with an unlinked hash must error, not panic or succeed")
	}
}

// --- signaturemethod.go: signValue wrong-key-type guards (line 69) ---

func TestVmcovSignValueRejectsWrongKeyType(t *testing.T) {
	rsa := rsaKey(t)
	ec := ecdsaKey(t, elliptic.P256())
	ed := ed25519Key(t)
	cases := []struct {
		name string
		id   AlgorithmID
		priv crypto.PrivateKey // deliberately the WRONG family for id
	}{
		// algRSAPKCS1 wants *rsa.PrivateKey.
		{"PKCS1-with-ECDSA", AlgRSASHA256, ec.priv},
		// algRSAPSS wants *rsa.PrivateKey.
		{"PSS-with-ECDSA", AlgRSAPSSSHA256, ec.priv},
		// algECDSA wants *ecdsa.PrivateKey.
		{"ECDSA-with-RSA", AlgECDSASHA256, rsa.priv},
		// algEd25519 wants ed25519.PrivateKey.
		{"Ed25519-with-RSA", AlgEd25519, rsa.priv},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := signValue(tc.id, tc.priv, []byte("data"))
			if err == nil {
				t.Fatalf("signValue(%s) with a mismatched key returned no error", tc.id)
			}
			if out != nil {
				t.Errorf("signValue error path returned non-nil octets %x", out)
			}
		})
	}
	_ = ed
}

// --- signaturemethod.go: verifyValue wrong-key-type guards + invalid-signature sentinels (line 129) ---

func TestVmcovVerifyValueRejectsWrongKeyType(t *testing.T) {
	rsa := rsaKey(t)
	ec := ecdsaKey(t, elliptic.P256())
	cases := []struct {
		name string
		id   AlgorithmID
		pub  crypto.PublicKey // deliberately the WRONG family for id
	}{
		{"PKCS1-with-ECDSA", AlgRSASHA256, ec.pub},
		{"PSS-with-ECDSA", AlgRSAPSSSHA256, ec.pub},
		{"ECDSA-with-RSA", AlgECDSASHA256, rsa.pub},
		{"Ed25519-with-RSA", AlgEd25519, rsa.pub},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := verifyValue(tc.id, tc.pub, []byte("data"), []byte("sig")); err == nil {
				t.Fatalf("verifyValue(%s) with a mismatched key returned no error", tc.id)
			}
		})
	}
}

// TestVmcovVerifyValueInvalidSignatures drives the per-scheme "signature does not verify" branches
// (each maps the stdlib mismatch to the uniform ErrSignatureInvalid sentinel) with a correctly-typed
// key but a forged signature, isolating those branches from the wrong-key-type ones above.
func TestVmcovVerifyValueInvalidSignatures(t *testing.T) {
	data := []byte("<SignedInfo>octets</SignedInfo>")
	cases := []struct {
		name string
		id   AlgorithmID
		key  func(*testing.T) keyPair
	}{
		{"RSA-PKCS1", AlgRSASHA256, rsaKey},
		{"RSA-PSS", AlgRSAPSSSHA256, rsaKey},
		{"ECDSA", AlgECDSASHA256, func(t *testing.T) keyPair { return ecdsaKey(t, elliptic.P256()) }},
		{"Ed25519", AlgEd25519, ed25519Key},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kp := tc.key(t)
			// Produce a real signature, then corrupt it so the cryptographic check fails (not the
			// length/decode path) — this isolates the "!verify" branch returning ErrSignatureInvalid.
			sig, err := signValue(tc.id, kp.priv, data)
			if err != nil {
				t.Fatal(err)
			}
			sig[len(sig)-1] ^= 0xFF
			if err := verifyValue(tc.id, kp.pub, data, sig); !errors.Is(err, ErrSignatureInvalid) {
				t.Fatalf("forged %s signature: got %v, want ErrSignatureInvalid", tc.id, err)
			}
		})
	}
}

// TestVmcovVerifyValueECDSAMalformedLength drives the ECDSA P1363 decode-error branch
// (verifyValue line 178-180): a correctly-typed key with a signature whose length is not the
// 2*coord-byte size must error (not silently accept or panic).
func TestVmcovVerifyValueECDSAMalformedLength(t *testing.T) {
	ec := ecdsaKey(t, elliptic.P256())
	if err := verifyValue(AlgECDSASHA256, ec.pub, []byte("data"), []byte{0x01, 0x02, 0x03}); err == nil {
		t.Fatal("verifyValue accepted an ECDSA signature of the wrong length")
	}
}

// --- baseline.go: BaselineLevel.String default branch (line 22, 32-33) ---

func TestVmcovBaselineLevelStringAllAndUnknown(t *testing.T) {
	cases := []struct {
		level BaselineLevel
		want  string
	}{
		{BaselineBB, "B-B"},
		{BaselineBT, "B-T"},
		{BaselineBLT, "B-LT"},
		{BaselineBLTA, "B-LTA"},
		{BaselineLevel(99), "unknown"}, // out of range (above)
		{BaselineLevel(-1), "unknown"}, // out of range (below)
	}
	for _, tc := range cases {
		if got := tc.level.String(); got != tc.want {
			t.Errorf("BaselineLevel(%d).String() = %q, want %q", int(tc.level), got, tc.want)
		}
	}
}

// --- hmac.go: verifyHMAC propagates computeHMAC error (line 36, 38-40) ---

func TestVmcovVerifyHMACUnsupportedMethod(t *testing.T) {
	// An unrecognized MAC method must surface computeHMAC's error rather than report a MAC
	// mismatch (or, worse, accept). RSA-SHA256 is a signature method, never an HMAC method.
	// The error MUST NOT be ErrSignatureInvalid: if the error were swallowed, expected would be
	// nil and hmac.Equal(mac, nil) would yield a *mismatch* (ErrSignatureInvalid) for a non-nil
	// mac — masking the real "unsupported method" cause. So assert it is neither nil nor the
	// signature-invalid sentinel, and that it names the method.
	err := verifyHMAC(AlgRSASHA256, []byte("key"), []byte("data"), []byte("mac"))
	if err == nil {
		t.Fatal("verifyHMAC with an unsupported method must error")
	}
	if errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("unsupported MAC method reported as ErrSignatureInvalid (error swallowed?): %v", err)
	}
	// The error must be the same as computeHMAC's for that method (the propagated cause).
	if _, want := computeHMAC(AlgRSASHA256, []byte("key"), []byte("data")); want == nil || err.Error() != want.Error() {
		t.Fatalf("verifyHMAC error %v does not match computeHMAC error %v", err, want)
	}
	// Sanity: a supported method with a wrong MAC fails closed with the sentinel (the other branch).
	if err := verifyHMAC(AlgHMACSHA256, []byte("key"), []byte("data"), []byte("wrong")); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("wrong MAC for a supported method: got %v, want ErrSignatureInvalid", err)
	}
}

// --- keyinfo.go: parseX509Data fail-closed on malformed material (line 111) ---

func vmcovParseX509Data(t *testing.T, inner string) (*X509Data, error) {
	t.Helper()
	doc := parseDoc(t, `<X509Data xmlns="`+NamespaceDS+`" xmlns:d11="`+NamespaceDSig11+`">`+inner+`</X509Data>`)
	return parseX509Data(etreeEl(doc.Root()))
}

func TestVmcovParseX509DataFailsClosed(t *testing.T) {
	cases := []struct {
		name  string
		inner string
	}{
		{"certificate not base64", `<X509Certificate>!!!not base64!!!</X509Certificate>`},
		{"certificate base64 but not DER", `<X509Certificate>YWJjZGVm</X509Certificate>`}, // "abcdef"
		{"IssuerSerial missing SerialNumber", `<X509IssuerSerial><X509IssuerName>CN=CA</X509IssuerName></X509IssuerSerial>`},
		{"IssuerSerial missing IssuerName", `<X509IssuerSerial><X509SerialNumber>5</X509SerialNumber></X509IssuerSerial>`},
		{"serial not an integer", `<X509IssuerSerial><X509IssuerName>CN=CA</X509IssuerName><X509SerialNumber>nope</X509SerialNumber></X509IssuerSerial>`},
		{"SKI not base64", `<X509SKI>!!!</X509SKI>`},
		{"CRL not base64", `<X509CRL>!!!</X509CRL>`},
		{"Digest not base64", `<d11:X509Digest Algorithm="x">!!!</d11:X509Digest>`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := vmcovParseX509Data(t, tc.inner); err == nil {
				t.Fatalf("parseX509Data accepted malformed material (%s); must fail closed", tc.name)
			}
		})
	}
}

// TestVmcovParseX509DataValidCRL exercises the success arm of the X509CRL loop (a well-formed
// base64 CRL is decoded and recorded), the only non-error block left uncovered there.
func TestVmcovParseX509DataValidCRL(t *testing.T) {
	ca, caKey := testCA(t)
	crlDER := testCRL(t, ca, caKey)
	crlB64 := base64.StdEncoding.EncodeToString(crlDER)
	d, err := vmcovParseX509Data(t, `<X509CRL>`+crlB64+`</X509CRL>`)
	if err != nil {
		t.Fatalf("parseX509Data rejected a well-formed CRL: %v", err)
	}
	if len(d.CRLs) != 1 || !bytesEqualVmcov(d.CRLs[0], crlDER) {
		t.Fatalf("X509CRL not decoded into X509Data.CRLs (got %d entries)", len(d.CRLs))
	}
}

func bytesEqualVmcov(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// --- verifier.go: checkAlgorithms allow-list rejections (line 304) ---

func TestVmcovCheckAlgorithmsRejections(t *testing.T) {
	v := &Verifier{} // uses DefaultPolicy via policy()
	policy := v.policy()
	base := func() *SignedInfo {
		return &SignedInfo{
			CanonicalizationMethod: AlgExcC14N,
			SignatureMethod:        AlgRSASHA256,
			References: []*Reference{{
				HasURI: true, URI: "", DigestMethod: AlgSHA256,
				Transforms: []Transform{{Algorithm: AlgEnvelopedSignature}},
			}},
		}
	}
	// Sanity: the base SignedInfo is accepted, so each rejection below is attributable to the
	// single field it mutates (not a pre-existing failure).
	if err := v.checkAlgorithms(base(), policy); err != nil {
		t.Fatalf("base SignedInfo unexpectedly rejected: %v", err)
	}

	t.Run("disallowed canonicalization", func(t *testing.T) {
		si := base()
		si.CanonicalizationMethod = "urn:not-allowed-c14n"
		if err := v.checkAlgorithms(si, policy); !errors.Is(err, ErrAlgorithmNotAllowed) {
			t.Fatalf("got %v, want ErrAlgorithmNotAllowed", err)
		}
	})
	t.Run("disallowed signature method", func(t *testing.T) {
		si := base()
		si.SignatureMethod = AlgRSASHA1 // off the strict default allow-list
		if err := v.checkAlgorithms(si, policy); !errors.Is(err, ErrAlgorithmNotAllowed) {
			t.Fatalf("got %v, want ErrAlgorithmNotAllowed", err)
		}
	})
	t.Run("disallowed digest", func(t *testing.T) {
		si := base()
		si.References[0].DigestMethod = AlgSHA1 // off the strict default allow-list
		if err := v.checkAlgorithms(si, policy); !errors.Is(err, ErrAlgorithmNotAllowed) {
			t.Fatalf("got %v, want ErrAlgorithmNotAllowed", err)
		}
	})
	t.Run("disallowed transform", func(t *testing.T) {
		si := base()
		si.References[0].Transforms = []Transform{{Algorithm: "urn:hostile-transform"}}
		if err := v.checkAlgorithms(si, policy); !errors.Is(err, ErrAlgorithmNotAllowed) {
			t.Fatalf("got %v, want ErrAlgorithmNotAllowed", err)
		}
	})
	t.Run("external reference denied by default", func(t *testing.T) {
		si := base()
		si.References[0].URI = "https://evil.example/x" // not same-document, policy denies external
		if err := v.checkAlgorithms(si, policy); err == nil {
			t.Fatal("external reference must be rejected when AllowExternalReferences is false")
		}
	})
	t.Run("external reference allowed when policy opts in", func(t *testing.T) {
		ext := DefaultPolicy()
		ext.AllowExternalReferences = true
		si := base()
		si.References[0].URI = "https://example.com/x"
		if err := v.checkAlgorithms(si, ext); err != nil {
			t.Fatalf("external reference rejected despite AllowExternalReferences: %v", err)
		}
	})
}

// --- verifier.go: resolvedElement dangling-reference guard (line 358, 363-365) ---

func TestVmcovResolvedElementResolveError(t *testing.T) {
	v := &Verifier{}
	// A document where the target id resolves to MULTIPLE elements: resolveID returns an error
	// (signature-wrapping risk). The guard at 363-365 must swallow it and return nil rather than
	// pick one of the colliding elements.
	doc := parseDoc(t, `<doc><a Id="dup"/><b Id="dup"/></doc>`)
	ref := &Reference{HasURI: true, URI: "#dup"}
	if el := v.resolvedElement(etreeDoc(doc), ref); el != nil {
		t.Fatalf("ambiguous (duplicate-id) reference resolved to %v, want nil", el)
	}
	// A same-document URI whose target ID does not exist: resolveID returns (nil, nil), and the
	// function returns nil (no panic on the missing target).
	if el := v.resolvedElement(etreeDoc(doc), &Reference{HasURI: true, URI: "#no-such-id"}); el != nil {
		t.Fatalf("dangling same-document reference resolved to %v, want nil", el)
	}
	// Control: a non-same-document reference also yields nil via the first guard.
	if el := v.resolvedElement(etreeDoc(doc), &Reference{HasURI: true, URI: "https://example/x"}); el != nil {
		t.Fatalf("external reference resolved to %v, want nil", el)
	}
}

// --- verifier.go: publicKeysEqual non-DSA mismatch arms (line 461, 466-468 & 470-472) ---

func TestVmcovPublicKeysEqualMismatch(t *testing.T) {
	rsa := rsaKey(t)
	ec := ecdsaKey(t, elliptic.P256())
	dsaPriv := dsaTestKey(t)

	// a has no Equal method and is NOT a *dsa.PublicKey → first guard returns false (466-468).
	// (A raw []byte is a valid crypto.PublicKey value with neither Equal nor DSA type.)
	if publicKeysEqual([]byte("not a key"), rsa.pub) {
		t.Error("a non-keylike, non-DSA value compared equal")
	}
	// a IS a *dsa.PublicKey but b is NOT → second guard returns false (470-472).
	if publicKeysEqual(&dsaPriv.PublicKey, rsa.pub) {
		t.Error("a DSA key compared equal to an RSA key")
	}
	if publicKeysEqual(&dsaPriv.PublicKey, ec.pub) {
		t.Error("a DSA key compared equal to an ECDSA key")
	}
	// Sanity: matching DSA keys via the component path still compare equal (473).
	clone := &dsa.PublicKey{Parameters: dsaPriv.Parameters, Y: new(big.Int).Set(dsaPriv.Y)}
	if !publicKeysEqual(&dsaPriv.PublicKey, clone) {
		t.Error("identical DSA keys did not compare equal via the component path")
	}
}

// --- validation.go: refineExpiredLeaf early returns (line 221, 222-224 & 227-229) ---

func TestVmcovRefineExpiredLeafNilLeaf(t *testing.T) {
	v := &Verifier{}
	// A nil leaf cannot be refined — status is unknown ⇒ OUT_OF_BOUNDS_NO_POE.
	if got := v.refineExpiredLeaf(nil, nil, &Signature{KeyInfo: &KeyInfo{}}, nil); got != OutOfBoundsNoPOE {
		t.Fatalf("refineExpiredLeaf(nil leaf) = %s, want OUT_OF_BOUNDS_NO_POE", got)
	}
}

func TestVmcovRefineExpiredLeafNoChain(t *testing.T) {
	// A real leaf but a verifier with NO trust roots: buildPastChain fails (ok=false) ⇒ the status
	// stays unknown, OUT_OF_BOUNDS_NO_POE — a refinement must not invent a "not revoked" claim.
	doc, sigEl, _ := validBES(t)
	sig, err := ParseSignature(sigEl)
	if err != nil {
		t.Fatal(err)
	}
	leaf := signingLeaf(sig)
	if leaf == nil {
		t.Fatal("test signature has no signing leaf")
	}
	v := &Verifier{} // Roots == nil ⇒ buildPastChain returns (nil, false)
	if got := v.refineExpiredLeaf(etreeDoc(doc), etreeEl(sigEl), sig, leaf); got != OutOfBoundsNoPOE {
		t.Fatalf("refineExpiredLeaf(no roots) = %s, want OUT_OF_BOUNDS_NO_POE", got)
	}
}

// --- validation.go: signatureValidationMaterial folds in TimeStampValidationData (line 303, 315-318) ---

func TestVmcovSignatureValidationMaterialIncludesTSVD(t *testing.T) {
	doc, sigEl, roots, tsa, ca, _, crlDER, ocspDER := ltaSigner(t)
	_ = roots
	// Embed B-LT material, then a B-LTA archive timestamp WITH TimeStampValidationData carrying TSA
	// certificates, a CRL, and an OCSP response — exactly the material the §5.2.6 union must fold in.
	if err := ExtendLT(doc, sigEl, &ValidationData{Certificates: []*x509.Certificate{ca}}); err != nil {
		t.Fatal(err)
	}
	tsvd := &ValidationData{
		Certificates:  []*x509.Certificate{tsa.caCert, tsa.cert},
		CRLs:          [][]byte{crlDER},
		OCSPResponses: [][]byte{ocspDER},
	}
	if err := ExtendLTA(doc, sigEl, tsa, ExtendLTAOptions{TimeStampValidationData: tsvd}); err != nil {
		t.Fatalf("extend LTA: %v", err)
	}

	sig, err := ParseSignature(sigEl)
	if err != nil {
		t.Fatal(err)
	}
	v := &Verifier{Roots: roots, TSARoots: tsa.roots}

	// Baseline: the same signature WITHOUT walking the TSVD branch — captured by comparing against a
	// signature stripped of its TimeStampValidationData would be brittle; instead assert that the TSA
	// certificates (which live ONLY in TimeStampValidationData, never in KeyInfo/CertificateValues of
	// the signer) appear in the returned union, proving lines 315-318 ran.
	union, crls, ocsps := v.signatureValidationMaterial(sig, etreeEl(sigEl))
	if !vmcovUnionContains(union, tsa.cert) || !vmcovUnionContains(union, tsa.caCert) {
		t.Fatalf("TimeStampValidationData certificates not folded into the certificate union")
	}
	if len(crls) == 0 {
		t.Fatalf("TimeStampValidationData CRL not folded into the revocation set")
	}
	if len(ocsps) == 0 {
		t.Fatalf("TimeStampValidationData OCSP not folded into the revocation set")
	}
}

func vmcovUnionContains(union []*x509.Certificate, want *x509.Certificate) bool {
	for _, c := range union {
		if c.Equal(want) {
			return true
		}
	}
	return false
}

// --- validation.go: bestSignatureTime guards (line 463) ---

func TestVmcovBestSignatureTimeNoTSARoots(t *testing.T) {
	// Without configured TSA trust anchors, no timestamp is a trusted proof of existence (§5.4):
	// best-signature-time is the current time, unchanged — even if SignatureTimeStamp tokens exist.
	doc, sigEl, _, _ := baselineSig(t, BaselineBT)
	fixed := time.Unix(tNow, 0)
	v := &Verifier{Now: func() time.Time { return fixed }} // TSARoots == nil
	if got := v.bestSignatureTime(etreeDoc(doc), etreeEl(sigEl)); !got.Equal(fixed) {
		t.Fatalf("bestSignatureTime with no TSARoots = %v, want current time %v", got, fixed)
	}
}

func TestVmcovBestSignatureTimeUntrustedTimestamp(t *testing.T) {
	// A SignatureTimeStamp signed by a TSA NOT anchored to the configured TSARoots does not validate
	// (§5.5.4 step 3b ⇒ token removed) — best-signature-time falls back to the current time.
	doc, sigEl, _, _ := baselineSig(t, BaselineBT)
	fixed := time.Unix(tNow, 0)
	otherTSA := newTestTSA(t) // a different, unrelated TSA root set
	v := &Verifier{TSARoots: otherTSA.roots, Now: func() time.Time { return fixed }}
	if got := v.bestSignatureTime(etreeDoc(doc), etreeEl(sigEl)); !got.Equal(fixed) {
		t.Fatalf("bestSignatureTime with an untrusted TSA token = %v, want current time %v", got, fixed)
	}
}

func TestVmcovBestSignatureTimeNoUnsignedProps(t *testing.T) {
	// A parseable signature with TSARoots configured but NO UnsignedSignatureProperties (a plain
	// BES): the usp==nil guard returns the current time unchanged — there are no timestamp tokens.
	doc, sigEl, _ := validBES(t)
	fixed := time.Unix(tNow, 0)
	v := &Verifier{TSARoots: x509.NewCertPool(), Now: func() time.Time { return fixed }}
	if got := v.bestSignatureTime(etreeDoc(doc), etreeEl(sigEl)); !got.Equal(fixed) {
		t.Fatalf("bestSignatureTime on a BES (no UnsignedSignatureProperties) = %v, want %v", got, fixed)
	}
}

func TestVmcovBestSignatureTimeParseFailure(t *testing.T) {
	// A sig element that does not parse as a Signature (ParseSignature errors) must not panic; the
	// guard returns the current time. TSARoots must be non-nil to reach the ParseSignature step.
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	bogus := etree.NewElement("ds:Signature") // no SignedInfo etc. ⇒ ParseSignature fails
	fixed := time.Unix(tNow, 0)
	v := &Verifier{TSARoots: x509.NewCertPool(), Now: func() time.Time { return fixed }}
	if got := v.bestSignatureTime(etreeDoc(doc), bogus); !got.Equal(fixed) {
		t.Fatalf("bestSignatureTime on an unparsable element = %v, want %v", got, fixed)
	}
}

// --- validation.go: signingLeaf nil guards (line 496, 503) ---

func TestVmcovSigningLeafAbsent(t *testing.T) {
	if signingLeaf(nil) != nil {
		t.Error("signingLeaf(nil) must be nil")
	}
	if signingLeaf(&Signature{}) != nil {
		t.Error("signingLeaf with nil KeyInfo must be nil")
	}
	// KeyInfo present but carries no certificate (e.g. a bare KeyValue): line 503 returns nil.
	if signingLeaf(&Signature{KeyInfo: &KeyInfo{}}) != nil {
		t.Error("signingLeaf with a certificate-less KeyInfo must be nil")
	}
}
