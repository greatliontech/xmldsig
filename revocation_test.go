package xmldsig

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/beevik/etree"
	"golang.org/x/crypto/ocsp"
)

// ocspResponder issues a delegated OCSP responder certificate under ca, with or without the
// id-kp-OCSPSigning extended key usage.
func ocspResponder(t *testing.T, ca *x509.Certificate, caKey *rsa.PrivateKey, withEKU bool) (*x509.Certificate, *rsa.PrivateKey) {
	return ocspResponderWithValidity(t, ca, caKey, withEKU, time.Unix(0, 0), time.Unix(1<<31, 0))
}

func ocspResponderWithValidity(t *testing.T, ca *x509.Certificate, caKey *rsa.PrivateKey, withEKU bool, notBefore, notAfter time.Time) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(44), Subject: pkix.Name{CommonName: "OCSP Responder"},
		NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if withEKU {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// signedOCSP mints an OCSP response for serial (issued under issuer) signed by the responder cert.
func signedOCSP(t *testing.T, issuer, responder *x509.Certificate, responderKey *rsa.PrivateKey, serial *big.Int, status int) []byte {
	return signedOCSPAt(t, issuer, responder, responderKey, serial, status, time.Unix(revPast, 0))
}

func signedOCSPAt(t *testing.T, issuer, responder *x509.Certificate, responderKey *rsa.PrivateKey, serial *big.Int, status int, thisUpdate time.Time) []byte {
	t.Helper()
	tmpl := ocsp.Response{Status: status, SerialNumber: serial, ThisUpdate: thisUpdate, NextUpdate: time.Unix(revFuture, 0), ProducedAt: thisUpdate}
	if status == ocsp.Revoked {
		tmpl.RevokedAt = thisUpdate
		tmpl.RevocationReason = ocsp.Unspecified
	}
	if !responder.Equal(issuer) {
		tmpl.Certificate = responder // embed the delegated responder cert so the verifier can find it
	}
	der, err := ocsp.CreateResponse(issuer, responder, tmpl, responderKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

const (
	revPast   = 1600000000 // 2020 — a thisUpdate before "now"
	revFuture = 1 << 31    // 2038 — a nextUpdate after "now"
	revStaleU = 1000000000 // 2001 — a nextUpdate before "now" (stale)
)

// besWithCA builds a B-B XAdES signature over a leaf issued directly by a CA, returning the pieces
// needed to mint revocation data.
func besWithCA(t *testing.T) (*etree.Document, *etree.Element, *x509.Certificate, *rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).
		SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	return doc, sigEl, ca, caKey, leaf
}

// revokingCRL mints a CRL signed by issuer, revoking the given serials, valid thisUpdate..nextUpdate.
func revokingCRL(t *testing.T, issuer *x509.Certificate, issuerKey *rsa.PrivateKey, thisUpdate, nextUpdate time.Time, revoked ...*big.Int) []byte {
	t.Helper()
	var entries []x509.RevocationListEntry
	for _, s := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: s, RevocationTime: thisUpdate})
	}
	tmpl := &x509.RevocationList{Number: big.NewInt(7), ThisUpdate: thisUpdate, NextUpdate: nextUpdate, RevokedCertificateEntries: entries}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, issuer, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// crlWithSigAlg builds a non-revoking CRL signed under a chosen signature algorithm, to exercise the
// §5.6.2.2 step-2d crypto slide on the revocation data's OWN algorithm (distinct from the certificate's
// — same issuer key, different hash).
func crlWithSigAlg(t *testing.T, issuer *x509.Certificate, issuerKey *rsa.PrivateKey, alg x509.SignatureAlgorithm, thisUpdate, nextUpdate time.Time) []byte {
	t.Helper()
	tmpl := &x509.RevocationList{Number: big.NewInt(8), ThisUpdate: thisUpdate, NextUpdate: nextUpdate, SignatureAlgorithm: alg}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, issuer, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// revokingCRLWithReason builds a CRL revoking serial with an explicit RFC 5280 reason code, to
// exercise the §5.6.2.2 step-2b chain-model gating.
func revokingCRLWithReason(t *testing.T, issuer *x509.Certificate, issuerKey *rsa.PrivateKey, thisUpdate, nextUpdate time.Time, reason int, serial *big.Int) []byte {
	t.Helper()
	tmpl := &x509.RevocationList{
		Number: big.NewInt(9), ThisUpdate: thisUpdate, NextUpdate: nextUpdate,
		RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: serial, RevocationTime: thisUpdate, ReasonCode: reason}},
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, issuer, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func revokedOCSP(t *testing.T, issuer *x509.Certificate, issuerKey *rsa.PrivateKey, serial *big.Int) []byte {
	t.Helper()
	tmpl := ocsp.Response{
		Status: ocsp.Revoked, SerialNumber: serial,
		RevokedAt: time.Unix(revPast, 0), RevocationReason: ocsp.Unspecified,
		ThisUpdate: time.Unix(revPast, 0), NextUpdate: time.Unix(revFuture, 0), ProducedAt: time.Unix(revPast, 0),
	}
	der, err := ocsp.CreateResponse(issuer, issuer, tmpl, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func extendLTWith(t *testing.T, doc *etree.Document, sigEl *etree.Element, vd *ValidationData) {
	t.Helper()
	if err := Extend(doc, sigEl, LevelLT, ExtendOptions{ValidationData: vd}); err != nil {
		t.Fatal(err)
	}
}

func TestRevocationLeafRevokedByCRL(t *testing.T) {
	doc, sigEl, ca, caKey, leaf := besWithCA(t)
	crl := revokingCRL(t, ca, caKey, time.Unix(revPast, 0), time.Unix(revFuture, 0), leaf.SerialNumber)
	extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{crl}})
	rep := (&Verifier{Roots: rootsOf(ca)}).Validate(doc, sigEl, ProcessBasic)
	if rep.Indication != Indeterminate || rep.SubIndication != RevokedNoPOE {
		t.Errorf("got %s/%s, want INDETERMINATE/REVOKED_NO_POE", rep.Indication, rep.SubIndication)
	}
}

func TestRevocationLeafRevokedByOCSP(t *testing.T) {
	doc, sigEl, ca, caKey, leaf := besWithCA(t)
	extendLTWith(t, doc, sigEl, &ValidationData{OCSPResponses: [][]byte{revokedOCSP(t, ca, caKey, leaf.SerialNumber)}})
	rep := (&Verifier{Roots: rootsOf(ca)}).Validate(doc, sigEl, ProcessBasic)
	if rep.Indication != Indeterminate || rep.SubIndication != RevokedNoPOE {
		t.Errorf("got %s/%s, want INDETERMINATE/REVOKED_NO_POE", rep.Indication, rep.SubIndication)
	}
}

func TestRevocationCARevoked(t *testing.T) {
	root, rootKey := testCA(t)
	inter, interKey := issuedCert(t, "Intermediate", 30, true, root, rootKey, time.Time{}, time.Time{})
	leaf, leafKey := issuedCert(t, "Leaf", 31, false, inter, interKey, time.Time{}, time.Time{})
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	crl := revokingCRL(t, root, rootKey, time.Unix(revPast, 0), time.Unix(revFuture, 0), inter.SerialNumber) // root revokes the intermediate
	extendLTWith(t, doc, sigEl, &ValidationData{Certificates: []*x509.Certificate{inter}, CRLs: [][]byte{crl}})
	rep := (&Verifier{Roots: rootsOf(root)}).Validate(doc, sigEl, ProcessBasic)
	if rep.Indication != Indeterminate || rep.SubIndication != RevokedCANoPOE {
		t.Errorf("got %s/%s, want INDETERMINATE/REVOKED_CA_NO_POE (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

func TestRevocationForgedCRLIgnored(t *testing.T) {
	// INV-REVOCATION-AUTHENTIC: an attacker-supplied CRL revoking the leaf but signed by a DIFFERENT
	// key (even with a matching issuer DN) must NOT deny a valid signature — its signature does not
	// verify against the chain-validated issuer.
	doc, sigEl, ca, _, leaf := besWithCA(t)
	attacker, attackerKey := testCA(t) // same Subject CN "Test CA", different key
	forged := revokingCRL(t, attacker, attackerKey, time.Unix(revPast, 0), time.Unix(revFuture, 0), leaf.SerialNumber)
	extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{forged}})
	rep := (&Verifier{Roots: rootsOf(ca)}).Validate(doc, sigEl, ProcessBasic)
	if rep.Indication != Passed {
		t.Errorf("a forged (wrong-key) revoking CRL must be ignored; got %s/%s", rep.Indication, rep.SubIndication)
	}
}

func TestRevocationForgedOCSPIgnored(t *testing.T) {
	// INV-REVOCATION-AUTHENTIC (OCSP): a "revoked" OCSP response signed by a key that is not the
	// chain-validated issuer must NOT deny a valid signature.
	doc, sigEl, ca, _, leaf := besWithCA(t)
	attacker, attackerKey := testCA(t) // same Subject CN, different key
	forged := revokedOCSP(t, attacker, attackerKey, leaf.SerialNumber)
	extendLTWith(t, doc, sigEl, &ValidationData{OCSPResponses: [][]byte{forged}})
	rep := (&Verifier{Roots: rootsOf(ca)}).Validate(doc, sigEl, ProcessBasic)
	if rep.Indication != Passed {
		t.Errorf("a forged (wrong-key) OCSP response must be ignored; got %s/%s", rep.Indication, rep.SubIndication)
	}
}

func TestRevocationDelegatedResponderRequiresEKU(t *testing.T) {
	// M-1 (INV-REVOCATION-AUTHENTIC): a delegated OCSP responder WITHOUT id-kp-OCSPSigning must be
	// ignored — otherwise any end-entity certificate the CA issued could forge OCSP responses.
	doc, sigEl, ca, caKey, leaf := besWithCA(t)
	bad, badKey := ocspResponder(t, ca, caKey, false) // no OCSPSigning EKU
	extendLTWith(t, doc, sigEl, &ValidationData{OCSPResponses: [][]byte{signedOCSP(t, ca, bad, badKey, leaf.SerialNumber, ocsp.Revoked)}})
	if rep := (&Verifier{Roots: rootsOf(ca)}).Validate(doc, sigEl, ProcessBasic); rep.Indication != Passed {
		t.Errorf("non-OCSPSigning responder must be ignored; got %s/%s", rep.Indication, rep.SubIndication)
	}

	// A responder WITH the EKU is honoured.
	doc2, sig2, ca2, ca2Key, leaf2 := besWithCA(t)
	good, goodKey := ocspResponder(t, ca2, ca2Key, true)
	extendLTWith(t, doc2, sig2, &ValidationData{OCSPResponses: [][]byte{signedOCSP(t, ca2, good, goodKey, leaf2.SerialNumber, ocsp.Revoked)}})
	if rep := (&Verifier{Roots: rootsOf(ca2)}).Validate(doc2, sig2, ProcessBasic); rep.SubIndication != RevokedNoPOE {
		t.Errorf("OCSPSigning responder should be honoured; got %s/%s", rep.Indication, rep.SubIndication)
	}
}

func TestRevocationDelegatedResponderMustBeValid(t *testing.T) {
	doc, sigEl, ca, caKey, leaf := besWithCA(t)
	leafRevoked := revokingCRL(t, ca, caKey, time.Unix(revPast, 0), time.Unix(revFuture, 0), leaf.SerialNumber)
	expired, expiredKey := ocspResponderWithValidity(t, ca, caKey, true, time.Unix(0, 0), time.Unix(revStaleU, 0))
	freshGood := signedOCSPAt(t, ca, expired, expiredKey, leaf.SerialNumber, ocsp.Good, time.Unix(tNow, 0))
	extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{leafRevoked}, OCSPResponses: [][]byte{freshGood}})
	if rep := (&Verifier{Roots: rootsOf(ca), Now: fixedNow(tNow)}).Validate(doc, sigEl, ProcessBasic); rep.SubIndication != RevokedNoPOE {
		t.Fatalf("expired delegated responder must be ignored so CRL revocation wins; got %s/%s", rep.Indication, rep.SubIndication)
	}
}

func TestRevocationDelegatedResponderMustNotBeRevoked(t *testing.T) {
	doc, sigEl, ca, caKey, leaf := besWithCA(t)
	responder, responderKey := ocspResponder(t, ca, caKey, true)
	leafRevoked := revokingCRL(t, ca, caKey, time.Unix(revPast, 0), time.Unix(revFuture, 0), leaf.SerialNumber)
	responderRevoked := revokingCRL(t, ca, caKey, time.Unix(revPast, 0), time.Unix(revFuture, 0), responder.SerialNumber)
	freshGood := signedOCSPAt(t, ca, responder, responderKey, leaf.SerialNumber, ocsp.Good, time.Unix(tNow, 0))
	extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{leafRevoked, responderRevoked}, OCSPResponses: [][]byte{freshGood}})
	if rep := (&Verifier{Roots: rootsOf(ca), Now: fixedNow(tNow)}).Validate(doc, sigEl, ProcessBasic); rep.SubIndication != RevokedNoPOE {
		t.Fatalf("revoked delegated responder must be ignored so CRL revocation wins; got %s/%s", rep.Indication, rep.SubIndication)
	}
}

func TestRevocationOnHold(t *testing.T) {
	// §5.2.6 4-c: a certificateHold (suspended) certificate → TRY_LATER.
	doc, sigEl, ca, caKey, leaf := besWithCA(t)
	entries := []x509.RevocationListEntry{{SerialNumber: leaf.SerialNumber, RevocationTime: time.Unix(revPast, 0), ReasonCode: 6}} // certificateHold
	tmpl := &x509.RevocationList{Number: big.NewInt(9), ThisUpdate: time.Unix(revPast, 0), NextUpdate: time.Unix(revFuture, 0), RevokedCertificateEntries: entries}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, ca, caKey)
	if err != nil {
		t.Fatal(err)
	}
	extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{der}})
	if rep := (&Verifier{Roots: rootsOf(ca)}).Validate(doc, sigEl, ProcessBasic); rep.Indication != Indeterminate || rep.SubIndication != TryLater {
		t.Errorf("on-hold: got %s/%s, want INDETERMINATE/TRY_LATER", rep.Indication, rep.SubIndication)
	}
}

func TestRevocationLatestInstanceWins(t *testing.T) {
	// §5.2.6 NOTE 4: among authenticated instances, the latest issued wins — an older "good" CRL
	// must not mask a newer "revoked" CRL.
	doc, sigEl, ca, caKey, leaf := besWithCA(t)
	oldGood := revokingCRL(t, ca, caKey, time.Unix(revPast, 0), time.Unix(revFuture, 0))                          // 2020, revokes nothing
	newRevoked := revokingCRL(t, ca, caKey, time.Unix(1700000000, 0), time.Unix(revFuture, 0), leaf.SerialNumber) // 2023, revokes leaf
	extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{oldGood, newRevoked}})
	if rep := (&Verifier{Roots: rootsOf(ca)}).Validate(doc, sigEl, ProcessBasic); rep.SubIndication != RevokedNoPOE {
		t.Errorf("newer revoked CRL must win over older good; got %s/%s", rep.Indication, rep.SubIndication)
	}
}

func TestRevocationTimeAware(t *testing.T) {
	// §5.5.4 step 4: a revocation effective AFTER the validation time does not apply at that time —
	// the foundation of the best-signature-time POE flow (a cert revoked after the signature was
	// timestamped is not revoked at signing time).
	ca, caKey := testCA(t)
	leaf, _ := testLeaf(t, ca, caKey)
	revoked := time.Unix(1700000000, 0) // revocation effective 2023
	entries := []x509.RevocationListEntry{{SerialNumber: leaf.SerialNumber, RevocationTime: revoked}}
	tmpl := &x509.RevocationList{Number: big.NewInt(11), ThisUpdate: time.Unix(revPast, 0), NextUpdate: time.Unix(revFuture, 0), RevokedCertificateEntries: entries}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, ca, caKey)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	crls := []*x509.RevocationList{crl}

	if st := certRevocationStatus(leaf, ca, crls, nil, time.Unix(1650000000, 0)); st == revRevoked { // 2022, before revocation
		t.Error("cert revoked in 2023 must NOT be revoked at a 2022 validation time")
	}
	if st := certRevocationStatus(leaf, ca, crls, nil, time.Unix(1760000000, 0)); st != revRevoked { // 2025, after revocation
		t.Error("cert revoked in 2023 must be revoked at a 2025 validation time")
	}
}

func TestRevocationRequireNoData(t *testing.T) {
	doc, sigEl, ca, _, _ := besWithCA(t)
	rep := (&Verifier{Roots: rootsOf(ca), RequireRevocation: true}).Validate(doc, sigEl, ProcessBasic)
	if rep.Indication != Indeterminate || rep.SubIndication != TryLater {
		t.Errorf("RequireRevocation with no data: got %s/%s, want INDETERMINATE/TRY_LATER", rep.Indication, rep.SubIndication)
	}
}

func TestRevocationGoodFreshSatisfiesRequire(t *testing.T) {
	doc, sigEl, ca, caKey, _ := besWithCA(t)
	crl := revokingCRL(t, ca, caKey, time.Unix(revPast, 0), time.Unix(revFuture, 0)) // covers the leaf's issuer, revokes nothing, fresh
	extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{crl}})
	rep := (&Verifier{Roots: rootsOf(ca), RequireRevocation: true}).Validate(doc, sigEl, ProcessBasic)
	if rep.Indication != Passed {
		t.Errorf("good fresh CRL should satisfy RequireRevocation; got %s/%s (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

func TestRevocationStaleRequired(t *testing.T) {
	doc, sigEl, ca, caKey, _ := besWithCA(t)
	stale := revokingCRL(t, ca, caKey, time.Unix(900000000, 0), time.Unix(revStaleU, 0)) // thisUpdate 2001-ish, nextUpdate 2001 ⇒ both past ⇒ stale
	extendLTWith(t, doc, sigEl, &ValidationData{CRLs: [][]byte{stale}})
	rep := (&Verifier{Roots: rootsOf(ca), RequireRevocation: true}).Validate(doc, sigEl, ProcessBasic)
	if rep.Indication != Indeterminate || rep.SubIndication != TryLater {
		t.Errorf("stale CRL with RequireRevocation: got %s/%s, want INDETERMINATE/TRY_LATER", rep.Indication, rep.SubIndication)
	}
	// Without RequireRevocation, stale data does not downgrade.
	if rep := (&Verifier{Roots: rootsOf(ca)}).Validate(doc, sigEl, ProcessBasic); rep.Indication != Passed {
		t.Errorf("stale CRL without RequireRevocation: got %s/%s, want TOTAL-PASSED", rep.Indication, rep.SubIndication)
	}
}
