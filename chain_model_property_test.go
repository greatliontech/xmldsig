package xmldsig

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	mrand "math/rand"
	"testing"
	"time"
)

// assertChainModelSound re-verifies that a chain buildPastChainModel ACCEPTED satisfies its own
// contract (the §5.6.2.1 chain-model + RFC 5280 §6.1 properties this validator promises). It needs no
// oracle: it independently re-checks the returned chain. Any accepted chain violating one of these is a
// soundness defect (a potential trust bypass), so this is the invariant the property test enforces.
func assertChainModelSound(t *testing.T, chain []*x509.Certificate, root *x509.Certificate, desc string) {
	t.Helper()
	if len(chain) == 0 {
		t.Fatalf("%s: accepted an empty chain", desc)
	}
	for i := 0; i+1 < len(chain); i++ {
		sub, iss := chain[i], chain[i+1]
		if err := sub.CheckSignatureFrom(iss); err != nil {
			t.Errorf("%s: link %d signature/CA invalid: %v", desc, i, err)
		}
		// Chain-model validity: the issuer must have been valid at the moment it issued the subordinate.
		if sub.NotBefore.Before(iss.NotBefore) || sub.NotBefore.After(iss.NotAfter) {
			t.Errorf("%s: link %d violates chain-model validity (issuer window [%s,%s] excludes subordinate notBefore %s)",
				desc, i, iss.NotBefore, iss.NotAfter, sub.NotBefore)
		}
	}
	// Constraint check is INDEPENDENT of chainModelSafe (the function under test): the expected
	// fail-safe OID set is hardcoded here, so a production change that drops one is caught, not masked.
	constraintOIDs := []asn1.ObjectIdentifier{{2, 5, 29, 30}, {2, 5, 29, 36}, {2, 5, 29, 33}, {2, 5, 29, 54}}
	for i, c := range chain {
		if len(c.UnhandledCriticalExtensions) > 0 {
			t.Errorf("%s: accepted chain cert %d has an unhandled critical extension", desc, i)
		}
		for _, ext := range c.Extensions {
			for _, oid := range constraintOIDs {
				if ext.Id.Equal(oid) {
					t.Errorf("%s: accepted chain cert %d carries an unenforced constraint %v", desc, i, oid)
				}
			}
		}
	}
	if last := chain[len(chain)-1]; !last.Equal(root) {
		t.Errorf("%s: accepted chain does not terminate at the trusted root", desc)
	}
}

// TestBuildPastChainModelSoundnessProperty fuzzes buildPastChainModel with random certificate
// hierarchies — random depth, random (often non-overlapping) validity windows, and occasionally an
// injected name constraint or a forged (wrong-key) link — and enforces the soundness invariant on every
// ACCEPTED chain. A bug that accepts an invalid link (a trust bypass) fails the property.
func TestBuildPastChainModelSoundnessProperty(t *testing.T) {
	rng := mrand.New(mrand.NewSource(20240624))

	// A reused key pool keeps the test fast (cert signing, not key generation, dominates).
	const nKeys = 8
	keys := make([]*ecdsa.PrivateKey, nKeys)
	for i := range keys {
		k, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = k
	}
	pick := func() *ecdsa.PrivateKey { return keys[rng.Intn(nKeys)] }

	var serial int64
	mkCert := func(cn string, key, signerKey *ecdsa.PrivateKey, issuer *x509.Certificate, nb, na time.Time, isCA, nameConstraint bool) *x509.Certificate {
		serial++
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: nb, NotAfter: na, BasicConstraintsValid: true, IsCA: isCA,
		}
		if isCA {
			tmpl.KeyUsage = x509.KeyUsageCertSign
		}
		if nameConstraint {
			tmpl.PermittedDNSDomains = []string{"example.com"}
		}
		parent := tmpl // self-signed when no issuer
		if issuer != nil {
			parent = issuer
		}
		der, err := x509.CreateCertificate(cryptorand.Reader, tmpl, parent, &key.PublicKey, signerKey)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	randTime := func() time.Time { return time.Unix(1_000_000_000+rng.Int63n(400_000_000), 0) }
	randDur := func() time.Duration { return time.Duration(rng.Int63n(300_000_000)+10_000_000) * time.Second }
	// subordinateNB picks the subordinate's notBefore: 75% inside the issuer's validity window (so the link
	// is chain-model-valid) and 25% anywhere (often outside → the link should be rejected).
	subordinateNB := func(issuerNB, issuerNA time.Time) time.Time {
		if rng.Intn(4) != 0 {
			span := issuerNA.Unix() - issuerNB.Unix()
			if span <= 0 {
				return issuerNB
			}
			return time.Unix(issuerNB.Unix()+rng.Int63n(span), 0)
		}
		return randTime()
	}

	accepts := 0
	for iter := 0; iter < 250; iter++ {
		nCA := rng.Intn(3) + 1 // 1..3 CA levels (root + 0..2 intermediates)
		rootKey := pick()
		rootNB := randTime()
		root := mkCert("prop-root", rootKey, rootKey, nil, rootNB, rootNB.Add(randDur()), true, rng.Intn(25) == 0)

		issuer, issuerKey, issuerNB, issuerNA := root, rootKey, root.NotBefore, root.NotAfter
		var pool []*x509.Certificate
		for level := 1; level < nCA; level++ {
			k := pick()
			nb := subordinateNB(issuerNB, issuerNA)
			inter := mkCert(fmt.Sprintf("prop-inter-%d-%d", iter, level), k, issuerKey, issuer, nb, nb.Add(randDur()), true, rng.Intn(20) == 0)
			pool = append(pool, inter)
			issuer, issuerKey, issuerNB, issuerNA = inter, k, inter.NotBefore, inter.NotAfter
		}

		// Leaf: usually signed by its true issuer; ~12% of the time FORGED — same issuer DN, signed by a
		// wrong key (built against a synthetic parent so CreateCertificate's key check passes). The builder
		// must reject the forgery (CheckSignatureFrom), so such an iteration produces no accepted chain.
		leafKey := pick()
		lnb := subordinateNB(issuerNB, issuerNA)
		var leaf *x509.Certificate
		if wrong := pick(); rng.Intn(8) == 0 && wrong != issuerKey {
			forgedParent := &x509.Certificate{RawSubject: issuer.RawSubject, PublicKey: wrong.Public()}
			leaf = mkCert(fmt.Sprintf("prop-leaf-%d", iter), leafKey, wrong, forgedParent, lnb, lnb.Add(randDur()), false, false)
		} else {
			leaf = mkCert(fmt.Sprintf("prop-leaf-%d", iter), leafKey, issuerKey, issuer, lnb, lnb.Add(randDur()), false, false)
		}

		// Occasionally pollute the candidate pool with the root and/or an unrelated decoy, then shuffle.
		if rng.Intn(3) == 0 {
			pool = append(pool, root)
		}
		if rng.Intn(4) == 0 {
			dk := pick()
			dnb := randTime()
			pool = append(pool, mkCert(fmt.Sprintf("prop-decoy-%d", iter), dk, dk, nil, dnb, dnb.Add(randDur()), true, false))
		}
		rng.Shuffle(len(pool), func(i, j int) { pool[i], pool[j] = pool[j], pool[i] })

		v := &Verifier{Roots: rootsOf(root), Policy: chainModelPolicy()}
		chain, ok := v.buildPastChain(leaf, pool)
		if ok {
			accepts++
			assertChainModelSound(t, chain, root, fmt.Sprintf("iter %d (nCA=%d)", iter, nCA))
		}
	}
	// Guard against a mis-tuned generator that never exercises the accept path (which is where soundness
	// matters); the bias above should yield well over this floor.
	if accepts < 30 {
		t.Errorf("property exercised only %d accepted chains; the generator is mis-tuned (accept path under-tested)", accepts)
	}
	t.Logf("soundness property: %d/250 hierarchies accepted and re-verified", accepts)
}
