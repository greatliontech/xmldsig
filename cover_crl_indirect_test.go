package xmldsig

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// cicovBuildIndirectRaw signs an indirect CRL with crlIssuer, revoking `serial` and naming
// `certIssuerDN` as that entry's certificate issuer, with explicit IDP scope flags and explicit
// thisUpdate/nextUpdate. It is the model buildIndirectCRL generalised so the IDP cert-type scope filter
// and the §5.6.2.2 issued-before-control-time filter can both be driven.
func cicovBuildIndirectRaw(t *testing.T, crlIssuer *x509.Certificate, crlIssuerKey *rsa.PrivateKey, serial *big.Int, certIssuerDN []byte, revTime, thisUpd, nextUpd time.Time, onlyUser, onlyCA bool) *x509.RevocationList {
	t.Helper()
	tmpl := &x509.RevocationList{
		Number: big.NewInt(7), ThisUpdate: thisUpd, NextUpdate: nextUpd,
		ExtraExtensions: []pkix.Extension{{Id: oidExtIssuingDistributionPoint, Critical: true, Value: idpExtValue(true, onlyUser, onlyCA)}},
		RevokedCertificateEntries: []x509.RevocationListEntry{{
			SerialNumber: serial, RevocationTime: revTime,
			ExtraExtensions: []pkix.Extension{{Id: oidExtCertificateIssuer, Value: certIssuerExtValue(certIssuerDN)}},
		}},
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, crlIssuer, crlIssuerKey)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	return crl
}

// cicovCACert mints a CA certificate signed by parent with the given subject and serial. When crlSign is
// false its KeyUsage is non-zero but OMITS KeyUsageCRLSign — issuedCert always sets cRLSign on CA certs,
// so the cRLSign-rejection branch needs a directly-built template. Two such certs sharing a subject
// (same CN) produce byte-equal RawSubject, which the bad-signature impostor relies on.
func cicovCACert(t *testing.T, subject pkix.Name, serial int64, crlSign bool, parent *x509.Certificate, parentKey *rsa.PrivateKey) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ku := x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature
	if crlSign {
		ku |= x509.KeyUsageCRLSign
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: subject,
		NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<31, 0),
		KeyUsage:              ku,
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// TestCicovParseCertificateIssuerDNReject drives the two error returns of parseCertificateIssuerDN that
// the model test (empty-SEQUENCE → ok=false via loop-exit) does not reach: a non-SEQUENCE outer value
// (line 103-105) and a SEQUENCE whose body is a truncated/malformed GeneralName (line 109-111). Both are
// rejection paths: a malformed certificateIssuer must yield ok=false so the per-entry issuer falls back
// to the CRL default instead of silently matching whatever bytes were supplied.
func TestCicovParseCertificateIssuerDNReject(t *testing.T) {
	cases := []struct {
		name string
		der  []byte
	}{
		// Outer tag is INTEGER (0x02), not SEQUENCE — ReadASN1(SEQUENCE) fails (line 103-105).
		{"non-sequence outer", []byte{0x02, 0x01, 0x00}},
		// Empty input — ReadASN1 fails (no tag at all) (line 103-105).
		{"empty input", []byte{}},
		// A bare directoryName [4] (tag 0xA4) NOT wrapped in the required outer GeneralNames SEQUENCE.
		// The outer SEQUENCE guard (line 103-105) must reject it: dropping that guard would let the loop
		// read the unwrapped directoryName and wrongly return ok=true with attacker-controlled DER.
		{"unwrapped directoryname", []byte{0xA4, 0x02, 0x30, 0x00}},
		// Valid SEQUENCE header announcing 4 content bytes, body is a truncated GeneralName (tag 0xA4
		// claims length 0x05 yet no content follows) — ReadAnyASN1 inside the loop fails (line 109-111).
		{"truncated generalname", []byte{0x30, 0x04, 0xA4, 0x05, 0x00, 0x00}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if dn, ok := parseCertificateIssuerDN(tc.der); ok {
				t.Errorf("malformed certificateIssuer must yield ok=false, got ok=true dn=%x", dn)
			}
		})
	}
}

// TestCicovIndirectRevocationNilRoots covers the fail-closed guard at line 166-168: when no trust roots
// are configured, NO CRL issuer can be authenticated, so indirectRevocation must short-circuit to
// not-revoked rather than honoring a CRL it cannot validate.
func TestCicovIndirectRevocationNilRoots(t *testing.T) {
	root, rootKey := testCA(t)
	crlIssuer, crlIssuerKey := issuedCert(t, "Indirect CRL Issuer", 200, true, root, rootKey, time.Time{}, time.Time{})
	certCA, certCAKey := issuedCert(t, "Cert CA", 201, true, root, rootKey, time.Time{}, time.Time{})
	target, _ := issuedCert(t, "Target", 202, false, certCA, certCAKey, time.Time{}, time.Time{})
	crl := buildIndirectCRL(t, crlIssuer, crlIssuerKey, target.SerialNumber, certCA.RawSubject, time.Unix(crlThis, 0))
	candidates := []*x509.Certificate{crlIssuer, certCA, target}

	v := &Verifier{Roots: nil, Now: fixedNow(tNow)} // no roots configured at all
	if revoked, _, _ := v.indirectRevocation(target, []*x509.RevocationList{crl}, candidates, time.Unix(tNow, 0)); revoked {
		t.Error("indirectRevocation with nil Roots must not honor any indirect CRL")
	}
}

// TestCicovIndirectRevocationScope covers the IDP cert-type scope filters at line 174-175
// (onlyContainsCACerts on a non-CA cert) and line 177-178 (onlyContainsUserCerts on a CA cert): a CRL
// scoped to a different certificate class must be skipped, not used to revoke a cert outside its scope.
func TestCicovIndirectRevocationScope(t *testing.T) {
	root, rootKey := testCA(t)
	crlIssuer, crlIssuerKey := issuedCert(t, "Indirect CRL Issuer", 210, true, root, rootKey, time.Time{}, time.Time{})
	certCA, certCAKey := issuedCert(t, "Cert CA", 211, true, root, rootKey, time.Time{}, time.Time{})
	leaf, _ := issuedCert(t, "Leaf", 212, false, certCA, certCAKey, time.Time{}, time.Time{})
	candidates := []*x509.Certificate{crlIssuer, certCA, leaf}
	v := &Verifier{Roots: rootsOf(root), Now: fixedNow(tNow)}
	at := time.Unix(tNow, 0)
	this, next := time.Unix(crlThis, 0), time.Unix(revFuture, 0)

	// onlyContainsCACerts CRL revoking the (non-CA) leaf ⇒ out of scope ⇒ not honored (line 174-175).
	onlyCA := cicovBuildIndirectRaw(t, crlIssuer, crlIssuerKey, leaf.SerialNumber, certCA.RawSubject, this, this, next, false, true)
	if revoked, _, _ := v.indirectRevocation(leaf, []*x509.RevocationList{onlyCA}, candidates, at); revoked {
		t.Error("onlyContainsCACerts CRL must not revoke a non-CA certificate")
	}

	// onlyContainsUserCerts CRL revoking the (CA) certCA ⇒ out of scope ⇒ not honored (line 177-178).
	// certCA's own issuer is root, so the per-entry certificateIssuer names root.
	onlyUser := cicovBuildIndirectRaw(t, crlIssuer, crlIssuerKey, certCA.SerialNumber, root.RawSubject, this, this, next, true, false)
	if revoked, _, _ := v.indirectRevocation(certCA, []*x509.RevocationList{onlyUser}, candidates, at); revoked {
		t.Error("onlyContainsUserCerts CRL must not revoke a CA certificate")
	}

	// Control: the SAME onlyContainsCACerts scoping, but targeting the CA cert certCA, IS honored —
	// proving the skips above are the scope filter firing, not an unrelated mismatch.
	caRevoked := cicovBuildIndirectRaw(t, crlIssuer, crlIssuerKey, certCA.SerialNumber, root.RawSubject, this, this, next, false, true)
	if revoked, _, _ := v.indirectRevocation(certCA, []*x509.RevocationList{caRevoked}, candidates, at); !revoked {
		t.Error("onlyContainsCACerts CRL revoking a CA certificate must be honored (scope control)")
	}
}

// TestCicovIndirectRevInstancesFilters covers the three skip branches of indirectRevInstances that the
// existing tests do not isolate: the IDP cert-type scope filter (line 204-205), the §5.6.2.2 step-2a
// issued-before-control-time AND proven-by-POE filter (line 207-208), and the CRL-issuer-authentication
// failure (line 210-211). In every case NO revInstance may be produced — a fail-safe sliding source must
// never emit an instance from a CRL it cannot place in scope, in time, or authenticate. The nil-Roots
// short-circuit (line 195-196) is covered too.
func TestCicovIndirectRevInstancesFilters(t *testing.T) {
	root, rootKey := testCA(t)
	crlIssuer, crlIssuerKey := issuedCert(t, "Indirect CRL Issuer", 220, true, root, rootKey, time.Time{}, time.Time{})
	certCA, certCAKey := issuedCert(t, "Cert CA", 221, true, root, rootKey, time.Time{}, time.Time{})
	leaf, _ := issuedCert(t, "Leaf", 222, false, certCA, certCAKey, time.Time{}, time.Time{})
	candidates := []*x509.Certificate{crlIssuer, certCA, leaf}
	v := &Verifier{Roots: rootsOf(root), Now: fixedNow(tNow)}
	control := time.Unix(gAts, 0)
	this, next := time.Unix(crlThis, 0), time.Unix(revFuture, 0)

	// Baseline: an in-scope, in-time, authenticated, POE-proven indirect CRL DOES produce one instance.
	good := cicovBuildIndirectRaw(t, crlIssuer, crlIssuerKey, leaf.SerialNumber, certCA.RawSubject, this, this, next, false, false)
	goodPOE := newPOESet()
	goodPOE.add(good.Raw, this)
	if got := v.indirectRevInstances(leaf, []*x509.RevocationList{good}, candidates, goodPOE, control); len(got) != 1 {
		t.Fatalf("baseline in-scope/in-time/authenticated indirect CRL: got %d instances, want 1", len(got))
	}

	// (a) Scope filter (line 204-205): onlyContainsCACerts CRL vs the non-CA leaf ⇒ no instance.
	scoped := cicovBuildIndirectRaw(t, crlIssuer, crlIssuerKey, leaf.SerialNumber, certCA.RawSubject, this, this, next, false, true)
	scopedPOE := newPOESet()
	scopedPOE.add(scoped.Raw, this)
	if got := v.indirectRevInstances(leaf, []*x509.RevocationList{scoped}, candidates, scopedPOE, control); len(got) != 0 {
		t.Errorf("out-of-scope (onlyCA) CRL must yield no instances, got %d", len(got))
	}

	// (b1) ThisUpdate not before control-time (line 207-208, first clause): CRL issued AT/AFTER control.
	notBefore := cicovBuildIndirectRaw(t, crlIssuer, crlIssuerKey, leaf.SerialNumber, certCA.RawSubject, this, control.Add(time.Hour), next, false, false)
	nbPOE := newPOESet()
	nbPOE.add(notBefore.Raw, this)
	if got := v.indirectRevInstances(leaf, []*x509.RevocationList{notBefore}, candidates, nbPOE, control); len(got) != 0 {
		t.Errorf("CRL issued at/after control-time must yield no instances, got %d", len(got))
	}

	// (b2) No POE at or before control-time (line 207-208, second clause): CRL issued in time but with
	// no proof of existence by control ⇒ skipped.
	noPOE := newPOESet() // empty: good.Raw not added
	if got := v.indirectRevInstances(leaf, []*x509.RevocationList{good}, candidates, noPOE, control); len(got) != 0 {
		t.Errorf("CRL without POE at/before control must yield no instances, got %d", len(got))
	}

	// (c) Authentication failure (line 210-211): CRL issuer absent from the candidate set ⇒ cannot be
	// authenticated ⇒ skipped, even though in scope, in time and POE-proven.
	if got := v.indirectRevInstances(leaf, []*x509.RevocationList{good}, []*x509.Certificate{certCA, leaf}, goodPOE, control); len(got) != 0 {
		t.Errorf("unauthenticatable CRL issuer must yield no instances, got %d", len(got))
	}

	// nil Roots short-circuit (line 195-196): no instances regardless of CRL contents.
	vNil := &Verifier{Roots: nil, Now: fixedNow(tNow)}
	if got := vNil.indirectRevInstances(leaf, []*x509.RevocationList{good}, candidates, goodPOE, control); got != nil {
		t.Errorf("indirectRevInstances with nil Roots must return nil, got %v", got)
	}
}

// TestCicovAuthenticateCRLIssuerReject covers the rejection branches of authenticateCRLIssuer: a
// candidate that matches the CRL-issuer DN but lacks cRLSign key usage (line 238-239), and a candidate
// that matches the DN but did NOT sign the CRL — bad signature (line 241-242). Both must return nil: a
// CRL issuer that does not authenticate may NOT be used to revoke. The Intermediates-clone path
// (line 228-230) is exercised by supplying a non-nil Intermediates pool on the Verifier.
func TestCicovAuthenticateCRLIssuerReject(t *testing.T) {
	root, rootKey := testCA(t)
	crlIssuer, crlIssuerKey := issuedCert(t, "Indirect CRL Issuer", 230, true, root, rootKey, time.Time{}, time.Time{})
	certCA, certCAKey := issuedCert(t, "Cert CA", 231, true, root, rootKey, time.Time{}, time.Time{})
	target, _ := issuedCert(t, "Target", 232, false, certCA, certCAKey, time.Time{}, time.Time{})

	// Non-nil Intermediates pool to drive the clone branch (line 228-230).
	inter := x509.NewCertPool()
	inter.AddCert(certCA)
	v := &Verifier{Roots: rootsOf(root), Intermediates: inter, Now: fixedNow(tNow)}
	at := time.Unix(tNow, 0)

	// (1) cRLSign missing (line 238-239): a real cRLSign CA and a no-cRLSign candidate SHARE one subject
	// DN ("Shared CRL DN"). The real CA signs the CRL (so RawIssuer == that DN); only the no-cRLSign
	// candidate is offered, so its DN matches but the cRLSign guard must reject it ⇒ nil.
	sharedDN := pkix.Name{CommonName: "Shared CRL DN"}
	realIssuer, realIssuerKey := cicovCACert(t, sharedDN, 240, true, root, rootKey)
	noSign, _ := cicovCACert(t, sharedDN, 241, false, root, rootKey) // same DN, no cRLSign
	sharedCRL := buildIndirectCRL(t, realIssuer, realIssuerKey, target.SerialNumber, certCA.RawSubject, time.Unix(crlThis, 0))
	if got := v.authenticateCRLIssuer(sharedCRL, []*x509.Certificate{noSign, certCA, target}, at); got != nil {
		t.Errorf("a CRL-issuer candidate lacking cRLSign must not authenticate, got %v", got.Subject)
	}

	// (2) Bad signature (line 241-242): an impostor cRLSign CA shares crlIssuer's subject DN (so a CRL it
	// signs has RawIssuer == crlIssuer.RawSubject) but holds a different key. Presenting the GENUINE
	// crlIssuer as the only matching candidate, CheckSignatureFrom(crlIssuer) fails ⇒ rejected ⇒ nil.
	impostor, impostorKey := cicovCACert(t, crlIssuer.Subject, 242, true, root, rootKey)
	badSigCRL := buildIndirectCRL(t, impostor, impostorKey, target.SerialNumber, certCA.RawSubject, time.Unix(crlThis, 0))
	if got := v.authenticateCRLIssuer(badSigCRL, []*x509.Certificate{crlIssuer, certCA, target}, at); got != nil {
		t.Errorf("a CRL whose signature does not verify under the matching candidate must not authenticate, got %v", got.Subject)
	}

	// Control: the genuine crlIssuer DOES authenticate its own CRL (Intermediates-clone path intact).
	goodCRL := buildIndirectCRL(t, crlIssuer, crlIssuerKey, target.SerialNumber, certCA.RawSubject, time.Unix(crlThis, 0))
	if got := v.authenticateCRLIssuer(goodCRL, []*x509.Certificate{crlIssuer, certCA, target}, at); got == nil {
		t.Error("the genuine CRL issuer must authenticate its own CRL (Intermediates-clone control)")
	}

	// Intermediates-clone control (line 228-230, isolating): a CRL issuer chained root -> midCA ->
	// deepIssuer where midCA lives ONLY in v.Intermediates (NOT in candidates). The candidate deepIssuer
	// can only chain to root via the cloned Intermediates pool; if the clone is skipped, midCA is absent
	// from inter and Verify fails ⇒ nil. So this asserts the clone actually carried midCA forward.
	midCA, midCAKey := issuedCert(t, "Mid CA", 250, true, root, rootKey, time.Time{}, time.Time{})
	deepIssuer, deepIssuerKey := issuedCert(t, "Deep CRL Issuer", 251, true, midCA, midCAKey, time.Time{}, time.Time{})
	interMid := x509.NewCertPool()
	interMid.AddCert(midCA) // midCA ONLY here, not in candidates
	vMid := &Verifier{Roots: rootsOf(root), Intermediates: interMid, Now: fixedNow(tNow)}
	deepCRL := buildIndirectCRL(t, deepIssuer, deepIssuerKey, target.SerialNumber, certCA.RawSubject, time.Unix(crlThis, 0))
	if got := vMid.authenticateCRLIssuer(deepCRL, []*x509.Certificate{deepIssuer, certCA, target}, at); got == nil {
		t.Error("a CRL issuer chaining only through a v.Intermediates-only midCA must authenticate (clone control)")
	}
}
