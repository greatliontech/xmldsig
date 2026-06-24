package xmldsig

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// idpExtValue builds an IssuingDistributionPoint extension value carrying only the indirectCRL flag.
func idpExtValue(indirectCRL, onlyUser, onlyCA bool) []byte {
	var b cryptobyte.Builder
	b.AddASN1(cryptobyte_asn1.SEQUENCE, func(c *cryptobyte.Builder) {
		if onlyUser {
			c.AddASN1(cryptobyte_asn1.Tag(1).ContextSpecific(), func(c2 *cryptobyte.Builder) { c2.AddUint8(0xFF) })
		}
		if onlyCA {
			c.AddASN1(cryptobyte_asn1.Tag(2).ContextSpecific(), func(c2 *cryptobyte.Builder) { c2.AddUint8(0xFF) })
		}
		if indirectCRL {
			c.AddASN1(cryptobyte_asn1.Tag(4).ContextSpecific(), func(c2 *cryptobyte.Builder) { c2.AddUint8(0xFF) })
		}
	})
	der, _ := b.Bytes()
	return der
}

// certIssuerExtValue builds a certificateIssuer entry extension value (GeneralNames with a single
// directoryName [4]) naming the DN dn (a RawSubject/RawIssuer Name SEQUENCE).
func certIssuerExtValue(dn []byte) []byte {
	var b cryptobyte.Builder
	b.AddASN1(cryptobyte_asn1.SEQUENCE, func(c *cryptobyte.Builder) {
		c.AddASN1(cryptobyte_asn1.Tag(4).Constructed().ContextSpecific(), func(c2 *cryptobyte.Builder) {
			c2.AddBytes(dn)
		})
	})
	der, _ := b.Bytes()
	return der
}

// buildIndirectCRL signs an indirect CRL with crlIssuer that revokes `serial`, naming `certIssuerDN` as
// that entry's certificate issuer.
func buildIndirectCRL(t *testing.T, crlIssuer *x509.Certificate, crlIssuerKey *rsa.PrivateKey, serial *big.Int, certIssuerDN []byte, revTime time.Time) *x509.RevocationList {
	t.Helper()
	tmpl := &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: time.Unix(crlThis, 0), NextUpdate: time.Unix(revFuture, 0),
		ExtraExtensions: []pkix.Extension{{Id: oidExtIssuingDistributionPoint, Critical: true, Value: idpExtValue(true, false, false)}},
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

func TestCheckChainRevocationIndirect(t *testing.T) {
	// The Basic revocation check (EN 319 102-1 §5.2.6) honors an authenticated indirect CRL revoking the
	// signing certificate — a revocation the direct issuer-DN match would miss.
	root, rootKey := testCA(t)
	crlIssuer, crlIssuerKey := issuedCert(t, "Indirect CRL Issuer", 100, true, root, rootKey, time.Time{}, time.Time{})
	certCA, certCAKey := issuedCert(t, "Cert CA", 101, true, root, rootKey, time.Time{}, time.Time{})
	target, _ := issuedCert(t, "Target", 102, false, certCA, certCAKey, time.Time{}, time.Time{})
	crl := buildIndirectCRL(t, crlIssuer, crlIssuerKey, target.SerialNumber, certCA.RawSubject, time.Unix(crlThis, 0))
	res := &XAdESResult{
		Result:               &Result{Chains: [][]*x509.Certificate{{target, certCA, root}}},
		EmbeddedCertificates: []*x509.Certificate{crlIssuer},
		EmbeddedCRLs:         []*x509.RevocationList{crl},
	}
	v := &Verifier{Roots: rootsOf(root), Now: fixedNow(tNow)}
	if sub := v.checkChainRevocation(res, time.Unix(tNow, 0)); sub != RevokedNoPOE {
		t.Errorf("indirect CRL revoking the leaf: got %s, want REVOKED_NO_POE", sub)
	}
}

func TestSlideControlTimeIndirectRevocation(t *testing.T) {
	// SAFETY: a certificate that has a direct GOOD CRL but is also revoked by an authenticated indirect
	// CRL must still slide control-time to the indirect revocation time — so the §5.6 process cannot
	// recover it as if unrevoked (the masking scenario the integration prevents).
	const revAt = crlThis
	root, rootKey := testCA(t)
	crlIssuer, crlIssuerKey := issuedCert(t, "Indirect CRL Issuer", 100, true, root, rootKey, time.Time{}, time.Time{})
	certCA, certCAKey := issuedCert(t, "Cert CA", 101, true, root, rootKey, time.Time{}, time.Time{})
	target, _ := issuedCert(t, "Target", 102, false, certCA, certCAKey, time.Unix(leafNB, 0), time.Unix(leafNA, 0))
	chain := []*x509.Certificate{target, certCA, root}
	candidates := []*x509.Certificate{target, certCA, root, crlIssuer}

	directGood, err := x509.ParseRevocationList(revokingCRL(t, certCA, certCAKey, time.Unix(crlThis, 0), time.Unix(revFuture, 0))) // certCA-signed, target good
	if err != nil {
		t.Fatal(err)
	}
	rootGood, err := x509.ParseRevocationList(revokingCRL(t, root, rootKey, time.Unix(crlThis, 0), time.Unix(revFuture, 0))) // root-signed, certCA good
	if err != nil {
		t.Fatal(err)
	}
	indirect := buildIndirectCRL(t, crlIssuer, crlIssuerKey, target.SerialNumber, certCA.RawSubject, time.Unix(revAt, 0))
	crls := []*x509.RevocationList{directGood, rootGood, indirect}
	poe := newPOESet()
	for _, c := range crls {
		poe.add(c.Raw, time.Unix(gAts, 0))
	}
	v := &Verifier{Roots: rootsOf(root), Now: fixedNow(tNow)}
	got, ok := v.slideControlTime(chain, poe, crls, nil, candidates)
	if !ok || !got.Equal(time.Unix(revAt, 0)) {
		t.Errorf("control = %v (ok=%v), want slid to the indirect revocation time %v", got, ok, time.Unix(revAt, 0))
	}
}

func TestParseIDP(t *testing.T) {
	cases := []struct {
		name                       string
		indirect, onlyUser, onlyCA bool
	}{
		{"indirect", true, false, false},
		{"plain", false, false, false},
		{"onlyUser", false, true, false},
		{"onlyCA+indirect", true, false, true},
	}
	for _, tc := range cases {
		info, err := parseIDP(idpExtValue(tc.indirect, tc.onlyUser, tc.onlyCA))
		if err != nil {
			t.Fatalf("%s: parseIDP: %v", tc.name, err)
		}
		if info.indirectCRL != tc.indirect || info.onlyUserCerts != tc.onlyUser || info.onlyCACerts != tc.onlyCA {
			t.Errorf("%s: got %+v, want indirect=%v onlyUser=%v onlyCA=%v", tc.name, info, tc.indirect, tc.onlyUser, tc.onlyCA)
		}
	}
	if _, err := parseIDP([]byte{0x05, 0x00}); err == nil {
		t.Error("parseIDP must reject a non-SEQUENCE")
	}

	// A constructed-encoded indirectCRL boolean (BER 0xA4, not DER primitive 0x84) must still be
	// recognized as indirect — misreading it as a direct CRL would silently drop the revocation.
	var cb cryptobyte.Builder
	cb.AddASN1(cryptobyte_asn1.SEQUENCE, func(c *cryptobyte.Builder) {
		c.AddASN1(cryptobyte_asn1.Tag(4).Constructed().ContextSpecific(), func(c2 *cryptobyte.Builder) { c2.AddUint8(0xFF) })
	})
	constructed, _ := cb.Bytes()
	if info, err := parseIDP(constructed); err != nil || !info.indirectCRL {
		t.Errorf("constructed indirectCRL boolean: got %+v err=%v, want indirectCRL=true", info, err)
	}
}

func TestParseCertificateIssuerDN(t *testing.T) {
	ca, _ := testCA(t)
	dn, ok := parseCertificateIssuerDN(certIssuerExtValue(ca.RawSubject))
	if !ok {
		t.Fatal("parseCertificateIssuerDN: not ok")
	}
	if string(dn) != string(ca.RawSubject) {
		t.Errorf("directoryName DER mismatch:\n got %x\nwant %x", dn, ca.RawSubject)
	}
	if _, ok := parseCertificateIssuerDN([]byte{0x30, 0x00}); ok {
		t.Error("empty GeneralNames must yield ok=false")
	}
}

func TestIndirectRevocation(t *testing.T) {
	root, rootKey := testCA(t)
	crlIssuer, crlIssuerKey := issuedCert(t, "Indirect CRL Issuer", 100, true, root, rootKey, time.Time{}, time.Time{})
	certCA, certCAKey := issuedCert(t, "Cert CA", 101, true, root, rootKey, time.Time{}, time.Time{})
	target, _ := issuedCert(t, "Target", 102, false, certCA, certCAKey, time.Time{}, time.Time{})
	candidates := []*x509.Certificate{crlIssuer, certCA, target}
	v := &Verifier{Roots: rootsOf(root), Now: fixedNow(tNow)}

	// An indirect CRL (signed by crlIssuer) revoking the target, whose own issuer is certCA, is honored.
	crl := buildIndirectCRL(t, crlIssuer, crlIssuerKey, target.SerialNumber, certCA.RawSubject, time.Unix(crlThis, 0))
	if revoked, _, _ := v.indirectRevocation(target, []*x509.RevocationList{crl}, candidates, time.Unix(tNow, 0)); !revoked {
		t.Error("an authenticated indirect CRL revoking the target must be honored")
	}

	// Wrong certificateIssuer DN (names root instead of certCA) ⇒ the entry does not apply to the target.
	wrongIssuer := buildIndirectCRL(t, crlIssuer, crlIssuerKey, target.SerialNumber, root.RawSubject, time.Unix(crlThis, 0))
	if revoked, _, _ := v.indirectRevocation(target, []*x509.RevocationList{wrongIssuer}, candidates, time.Unix(tNow, 0)); revoked {
		t.Error("an entry whose certificateIssuer is not the target's issuer must not revoke it")
	}

	// CRL issuer absent from the candidate set ⇒ cannot be authenticated ⇒ not honored (conservative).
	if revoked, _, _ := v.indirectRevocation(target, []*x509.RevocationList{crl}, []*x509.Certificate{certCA, target}, time.Unix(tNow, 0)); revoked {
		t.Error("an indirect CRL whose issuer cannot be authenticated must not be honored")
	}

	// CRL issuer not trusted (empty roots) ⇒ not honored.
	vUntrusted := &Verifier{Roots: x509.NewCertPool(), Now: fixedNow(tNow)}
	if revoked, _, _ := vUntrusted.indirectRevocation(target, []*x509.RevocationList{crl}, candidates, time.Unix(tNow, 0)); revoked {
		t.Error("an indirect CRL whose issuer does not chain to a trusted root must not be honored")
	}

	// A CRL carrying an IDP but WITHOUT the indirectCRL flag (a scoped DIRECT CRL) must not be processed
	// by the indirect path, even when signed by crlIssuer and naming certCA per-entry.
	notIndTmpl := &x509.RevocationList{
		Number: big.NewInt(2), ThisUpdate: time.Unix(crlThis, 0), NextUpdate: time.Unix(revFuture, 0),
		ExtraExtensions: []pkix.Extension{{Id: oidExtIssuingDistributionPoint, Value: idpExtValue(false, false, false)}},
		RevokedCertificateEntries: []x509.RevocationListEntry{{
			SerialNumber: target.SerialNumber, RevocationTime: time.Unix(crlThis, 0),
			ExtraExtensions: []pkix.Extension{{Id: oidExtCertificateIssuer, Value: certIssuerExtValue(certCA.RawSubject)}},
		}},
	}
	notIndDER, err := x509.CreateRevocationList(rand.Reader, notIndTmpl, crlIssuer, crlIssuerKey)
	if err != nil {
		t.Fatal(err)
	}
	notInd, err := x509.ParseRevocationList(notIndDER)
	if err != nil {
		t.Fatal(err)
	}
	if revoked, _, _ := v.indirectRevocation(target, []*x509.RevocationList{notInd}, candidates, time.Unix(tNow, 0)); revoked {
		t.Error("a CRL without the indirectCRL flag must not be honored by the indirect path")
	}

	// A non-indirect CRL (no IDP at all) is ignored by the indirect path (handled by the direct path).
	directDER := revokingCRL(t, certCA, certCAKey, time.Unix(crlThis, 0), time.Unix(revFuture, 0), target.SerialNumber)
	directCRL, err := x509.ParseRevocationList(directDER)
	if err != nil {
		t.Fatal(err)
	}
	if revoked, _, _ := v.indirectRevocation(target, []*x509.RevocationList{directCRL}, candidates, time.Unix(tNow, 0)); revoked {
		t.Error("a direct (non-indirect) CRL must not be matched by the indirect path")
	}
}
