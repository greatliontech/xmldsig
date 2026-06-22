package xmldsig

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/digitorus/timestamp"
)

// testTSA is an in-process RFC 3161 timestamp authority for tests: a TSA-CA root and a
// timestamping leaf certificate it issued.
type testTSA struct {
	caCert *x509.Certificate
	cert   *x509.Certificate
	key    crypto.Signer
	roots  *x509.CertPool
	now    time.Time
}

func newTestTSA(t *testing.T) *testTSA {
	t.Helper()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(0x7a0),
		Subject:               pkix.Name{CommonName: "Test TSA CA"},
		NotBefore:             time.Unix(0, 0),
		NotAfter:              time.Unix(1<<31, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x7a),
		Subject:      pkix.Name{CommonName: "Test TSA"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(1<<31, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	return &testTSA{caCert: caCert, cert: cert, key: key, roots: roots, now: time.Unix(1700000000, 0)}
}

func (tsa *testTSA) Timestamp(_ context.Context, input []byte, hash crypto.Hash) ([]byte, error) {
	reqDER, err := timestamp.CreateRequest(bytes.NewReader(input), &timestamp.RequestOptions{Hash: hash, Certificates: true})
	if err != nil {
		return nil, err
	}
	req, err := timestamp.ParseRequest(reqDER)
	if err != nil {
		return nil, err
	}
	ts := &timestamp.Timestamp{
		HashAlgorithm:     req.HashAlgorithm,
		HashedMessage:     req.HashedMessage,
		Time:              tsa.now,
		SerialNumber:      big.NewInt(1),
		Policy:            asn1.ObjectIdentifier{1, 2, 3, 4, 1}, // test TSA policy OID
		Certificates:      []*x509.Certificate{tsa.caCert},      // parent chain above the leaf
		AddTSACertificate: true,
	}
	respDER, err := ts.CreateResponseWithOpts(tsa.cert, tsa.key, crypto.SHA256)
	if err != nil {
		return nil, err
	}
	parsed, err := timestamp.ParseResponse(respDER)
	if err != nil {
		return nil, err
	}
	return parsed.RawToken, nil
}

func besSignerTS(t *testing.T) (*Signer, *x509.CertPool, time.Time) {
	t.Helper()
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	return &Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}, rootsOf(ca), time.Unix(1700000000, 0)
}

func TestXAdESExtendTRoundTrip(t *testing.T) {
	signer, roots, _ := besSignerTS(t)
	tsa := newTestTSA(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := signer.SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatalf("extend: %v", err)
	}
	res, err := (&Verifier{Roots: roots, TSARoots: tsa.roots}).VerifyXAdES(doc, sigEl)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(res.SignatureTimeStamps) != 1 {
		t.Fatalf("SignatureTimeStamps = %d, want 1", len(res.SignatureTimeStamps))
	}
	if !res.SignatureTimeStamps[0].Time.Equal(tsa.now) {
		t.Errorf("timestamp time = %v, want %v", res.SignatureTimeStamps[0].Time, tsa.now)
	}
}

func TestXAdESSignatureTimeStampImprintMismatch(t *testing.T) {
	// INV-TS-IMPRINT: a SignatureTimeStamp whose token imprints octets other than the
	// canonicalized ds:SignatureValue must be rejected, even though it is CMS-valid and the core
	// signature (and unsigned-property addition) still verify.
	signer, roots, _ := besSignerTS(t)
	tsa := newTestTSA(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, _ := signer.SignEnveloped(doc, doc.Root())

	token, err := tsa.Timestamp(context.Background(), []byte("not the signature value"), crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	usp := ensureUnsignedSignatureProperties(findQualifyingProperties(sigEl))
	usp.AddChild(buildXAdESTimeStamp("SignatureTimeStamp", nil, AlgExcC14N, token))

	if _, err := (&Verifier{Roots: roots}).Verify(doc, sigEl); err != nil {
		t.Fatalf("core verify should still pass: %v", err)
	}
	_, err = (&Verifier{Roots: roots, TSARoots: tsa.roots}).VerifyXAdES(doc, sigEl)
	if !errors.Is(err, ErrTimestampImprintMismatch) {
		t.Errorf("want ErrTimestampImprintMismatch, got %v", err)
	}
}

func TestXAdESTSATrust(t *testing.T) {
	signer, roots, _ := besSignerTS(t)
	tsa := newTestTSA(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, _ := signer.SignEnveloped(doc, doc.Root())
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	// An unrelated TSA root pool must not trust this token.
	otherTSA := newTestTSA(t)
	if _, err := (&Verifier{Roots: roots, TSARoots: otherTSA.roots}).VerifyXAdES(doc, sigEl); err == nil {
		t.Error("timestamp accepted under an unrelated TSA root")
	}
	// The correct TSA root trusts it.
	if _, err := (&Verifier{Roots: roots, TSARoots: tsa.roots}).VerifyXAdES(doc, sigEl); err != nil {
		t.Errorf("correct TSA root rejected: %v", err)
	}
}

// nonTimeStampingTSA issues a leaf with a TLS (ServerAuth) EKU instead of timeStamping, while
// still chaining to the same TSA-CA root — to exercise the RFC 3161 EKU requirement.
func (tsa *testTSA) withServerAuthLeaf(t *testing.T, ca *x509.Certificate, caKey crypto.Signer) *testTSA {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x7b),
		Subject:      pkix.Name{CommonName: "Not a TSA"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(1<<31, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	cert, _ := x509.ParseCertificate(der)
	return &testTSA{caCert: tsa.caCert, cert: cert, key: key, roots: tsa.roots, now: tsa.now}
}

func TestXAdESTimeStampRequiresTimeStampingEKU(t *testing.T) {
	// RFC 3161: a token signed by a cert WITHOUT the timeStamping EKU must be rejected, even
	// though that cert chains to the configured TSA root.
	signer, roots, _ := besSignerTS(t)
	tsa := newTestTSA(t)
	// Re-issue a TLS leaf under the same TSA CA (caKey is regenerated per newTestTSA, so issue a
	// fresh CA whose key we keep).
	caKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x7a0), Subject: pkix.Name{CommonName: "Test TSA CA"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<31, 0),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	roots2 := x509.NewCertPool()
	roots2.AddCert(caCert)
	tsa.caCert, tsa.roots = caCert, roots2
	badTSA := tsa.withServerAuthLeaf(t, caCert, caKey)

	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, _ := signer.SignEnveloped(doc, doc.Root())
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: badTSA}); err != nil {
		t.Fatal(err)
	}
	if _, err := (&Verifier{Roots: roots, TSARoots: roots2}).VerifyXAdES(doc, sigEl); err == nil {
		t.Error("accepted a timestamp from a certificate without the timeStamping EKU")
	}
}

func TestDataObjectsTimeStampExcludesSignedProperties(t *testing.T) {
	// White-box: the data-object imprint input must be exactly the data references' octets and
	// must NOT include the SignedProperties reference (sign/verify are symmetric, so a round-trip
	// alone cannot catch an exclusion regression).
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	signer := &Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}
	doc := parseDoc(t, `<root><data Id="d1">payload</data></root>`)
	sigEl, err := signer.SignDetached(doc, RefSpec{URI: "#d1", Id: "ref1"})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := ParseSignature(sigEl)
	if err != nil {
		t.Fatal(err)
	}
	got, err := dataObjectsTimeStampInput(doc, sig, defaultIDAttrs, nil)
	if err != nil {
		t.Fatal(err)
	}
	var dataRef *Reference
	for _, r := range sig.SignedInfo.References {
		if r.Type != XAdESSignedPropertiesType {
			dataRef = r
		}
	}
	want, err := referenceDigestInput(dataRef, doc, defaultIDAttrs)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("data-object imprint input (%d bytes) != the data reference octets (%d bytes); SignedProperties may have leaked in", len(got), len(want))
	}
}

func TestVerifyTimeStampTokenMalformed(t *testing.T) {
	// Malformed timestamps must error cleanly, never panic.
	policy := DefaultPolicy()
	cases := map[string]*etree.Element{
		"no EncapsulatedTimeStamp": buildBareTS(""),
		"bad base64":               buildBareTS("not base64!!!"),
		"not a token":              buildBareTS("aGVsbG8="), // valid base64, not a CMS token
	}
	for name, el := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := verifyTimeStampToken(el, []byte("x"), policy, nil); err == nil {
				t.Error("expected an error for malformed timestamp")
			}
		})
	}
}

func buildBareTS(encText string) *etree.Element {
	ts := etree.NewElement("xades:SignatureTimeStamp")
	ts.CreateAttr("xmlns:xades", NamespaceXAdES)
	if encText != "" {
		ts.CreateElement("xades:EncapsulatedTimeStamp").SetText(encText)
	}
	return ts
}

func TestXAdESExtendRequiresXAdES(t *testing.T) {
	kp := rsaKey(t)
	tsa := newTestTSA(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, _ := (&Signer{Key: kp.priv}).SignEnveloped(doc, doc.Root()) // plain XML-DSig
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err == nil {
		t.Error("Extend should require a XAdES signature")
	}
}

func TestXAdESDataObjectTimeStampAll(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	tsa := newTestTSA(t)
	signer := &Signer{
		Key:   leafKey,
		Certs: []*x509.Certificate{leaf},
		TSA:   tsa,
		XAdES: &XAdESProperties{DataObjectTimeStamps: []DataObjectTimeStamp{{}}}, // empty refs => All
	}
	doc := parseDoc(t, `<root><data Id="d1">payload</data></root>`)
	sigEl, err := signer.SignDetached(doc, RefSpec{URI: "#d1", Id: "ref1"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := (&Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots}).VerifyXAdES(doc, sigEl)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(res.DataObjectTimeStamps) != 1 {
		t.Errorf("DataObjectTimeStamps = %d, want 1", len(res.DataObjectTimeStamps))
	}
	// The data-object timestamp is signed (in SignedProperties): tampering it breaks core verify.
	sdop := xadesChild(res.SignedProperties, "SignedDataObjectProperties")
	if xadesChild(sdop, "AllDataObjectsTimeStamp") == nil {
		t.Error("AllDataObjectsTimeStamp not present in SignedDataObjectProperties")
	}
}

func TestXAdESDataObjectTimeStampIndividual(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	tsa := newTestTSA(t)
	signer := &Signer{
		Key:   leafKey,
		Certs: []*x509.Certificate{leaf},
		TSA:   tsa,
		XAdES: &XAdESProperties{DataObjectTimeStamps: []DataObjectTimeStamp{{ObjectReferences: []string{"#ref1"}}}},
	}
	doc := parseDoc(t, `<root><a Id="d1">a</a><b Id="d2">b</b></root>`)
	sigEl, err := signer.SignDetached(doc, RefSpec{URI: "#d1", Id: "ref1"}, RefSpec{URI: "#d2", Id: "ref2"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := (&Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots}).VerifyXAdES(doc, sigEl)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(res.DataObjectTimeStamps) != 1 {
		t.Fatalf("DataObjectTimeStamps = %d, want 1", len(res.DataObjectTimeStamps))
	}
	ind := xadesChild(xadesChild(res.SignedProperties, "SignedDataObjectProperties"), "IndividualDataObjectsTimeStamp")
	if ind == nil || xadesChild(ind, "Include") == nil {
		t.Error("IndividualDataObjectsTimeStamp/Include not built")
	}
}

func TestXAdESSigningCertValidAtTimestampTime(t *testing.T) {
	// The signing certificate must have been valid at the timestamp's genTime (spec §7).
	ca, caKey := testCA(t)
	// Leaf valid only until 2001; the TSA stamps at 2023 (default testTSA.now).
	leafKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "shortlived"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(1000000000, 0), // ~2001
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, ca, &leafKey.PublicKey, caKey)
	leaf, _ := x509.ParseCertificate(der)
	tsa := newTestTSA(t) // now = 2023, after the leaf expiry

	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).
		SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
		t.Fatal(err)
	}
	// Core verification at a time within the leaf validity passes...
	v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Now: func() time.Time { return time.Unix(500000000, 0) }}
	if _, err := v.Verify(doc, sigEl); err != nil {
		t.Fatalf("core verify should pass at 1985: %v", err)
	}
	// ...but the timestamp at 2023 is after the cert expired.
	if _, err := v.VerifyXAdES(doc, sigEl); err == nil {
		t.Error("VerifyXAdES accepted a timestamp after the signing certificate expired")
	}
}
