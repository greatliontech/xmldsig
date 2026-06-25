package xmldsig

import (
	"crypto"
	"crypto/dsa" //nolint:staticcheck // verify-only DSA test
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // DSA-SHA1 is a verify-only legacy method under test
	"encoding/base64"
	"math/big"
	"testing"
)

type equalKey interface {
	Equal(crypto.PublicKey) bool
}

func TestKeyValueRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		key  func(*testing.T) keyPair
	}{
		{"RSA", rsaKey},
		{"ECDSA-P256", func(t *testing.T) keyPair { return ecdsaKey(t, elliptic.P256()) }},
		{"ECDSA-P384", func(t *testing.T) keyPair { return ecdsaKey(t, elliptic.P384()) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kp := tc.key(t)
			doc := parseDoc(t, `<doc><content>x</content></doc>`)
			sigEl, err := (&Signer{Key: kp.priv, KeyInfo: KeyInfoKeyValue}).SignEnveloped(doc, doc.Root())
			if err != nil {
				t.Fatal(err)
			}
			sig, err := ParseSignature(sigEl)
			if err != nil {
				t.Fatal(err)
			}
			if sig.KeyInfo == nil || sig.KeyInfo.KeyValue == nil {
				t.Fatal("KeyValue not present/parsed")
			}
			if !sig.KeyInfo.KeyValue.(equalKey).Equal(kp.pub) {
				t.Error("parsed KeyValue does not equal the signer's public key")
			}
			// Verify by pinning the key.
			if _, err := (&Verifier{TrustedKeys: []crypto.PublicKey{kp.pub}}).Verify(doc, sigEl); err != nil {
				t.Errorf("verify with pinned key: %v", err)
			}
			// An unpinned KeyValue is untrusted (INV-KEYINFO-UNTRUSTED).
			other := rsaKey(t)
			if _, err := (&Verifier{TrustedKeys: []crypto.PublicKey{other.pub}}).Verify(doc, sigEl); err == nil {
				t.Error("verification trusted an unpinned KeyValue")
			}
			// No trust configuration at all => untrusted.
			if _, err := (&Verifier{}).Verify(doc, sigEl); err == nil {
				t.Error("verification trusted a bare KeyValue with no pinning")
			}
		})
	}
}

func TestParseKeyInfoContent(t *testing.T) {
	cert, _ := selfSignedCert(t)
	certB64 := base64.StdEncoding.EncodeToString(cert.Raw)
	src := `<KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#" xmlns:d11="http://www.w3.org/2009/xmldsig11#" Id="ki">
	  <KeyName>alice@example.com</KeyName>
	  <RetrievalMethod URI="#certstore" Type="http://www.w3.org/2000/09/xmldsig#X509Data"/>
	  <X509Data>
	    <X509SubjectName>CN=signer</X509SubjectName>
	    <X509IssuerSerial><X509IssuerName>CN=CA</X509IssuerName><X509SerialNumber>4242</X509SerialNumber></X509IssuerSerial>
	    <X509SKI>YWJj</X509SKI>
	    <X509Certificate>` + certB64 + `</X509Certificate>
	    <d11:X509Digest Algorithm="http://www.w3.org/2001/04/xmlenc#sha256">ZGVm</d11:X509Digest>
	  </X509Data>
	</KeyInfo>`
	doc := parseDoc(t, src)
	ki, err := parseKeyInfo(etreeEl(doc.Root()))
	if err != nil {
		t.Fatal(err)
	}
	if ki.Id != "ki" {
		t.Errorf("Id = %q", ki.Id)
	}
	if len(ki.KeyNames) != 1 || ki.KeyNames[0] != "alice@example.com" {
		t.Errorf("KeyNames = %v", ki.KeyNames)
	}
	if len(ki.RetrievalMethods) != 1 || ki.RetrievalMethods[0].URI != "#certstore" {
		t.Errorf("RetrievalMethods = %v", ki.RetrievalMethods)
	}
	if len(ki.X509Data) != 1 {
		t.Fatalf("X509Data = %d", len(ki.X509Data))
	}
	d := ki.X509Data[0]
	if len(d.Certificates) != 1 || d.Certificates[0].SerialNumber.Cmp(cert.SerialNumber) != 0 {
		t.Errorf("certificate not parsed")
	}
	if len(d.SubjectNames) != 1 || d.SubjectNames[0] != "CN=signer" {
		t.Errorf("SubjectNames = %v", d.SubjectNames)
	}
	if len(d.IssuerSerials) != 1 || d.IssuerSerials[0].SerialNumber.Cmp(big.NewInt(4242)) != 0 ||
		d.IssuerSerials[0].IssuerName != "CN=CA" {
		t.Errorf("IssuerSerials = %v", d.IssuerSerials)
	}
	if len(d.SKIs) != 1 || string(d.SKIs[0]) != "abc" {
		t.Errorf("SKIs = %v", d.SKIs)
	}
	if len(d.Digests) != 1 || d.Digests[0].Algorithm != AlgSHA256 || string(d.Digests[0].Value) != "def" {
		t.Errorf("Digests = %v", d.Digests)
	}
}

// --- DSA verification (verify-only) ---

func dsaTestKey(t *testing.T) *dsa.PrivateKey {
	t.Helper()
	var params dsa.Parameters
	if err := dsa.GenerateParameters(&params, rand.Reader, dsa.L1024N160); err != nil {
		t.Fatal(err)
	}
	priv := &dsa.PrivateKey{PublicKey: dsa.PublicKey{Parameters: params}}
	if err := dsa.GenerateKey(priv, rand.Reader); err != nil {
		t.Fatal(err)
	}
	return priv
}

// encodeDSASig encodes (r,s) as the fixed-width r‖s sized to q.
func encodeDSASig(priv *dsa.PrivateKey, r, s *big.Int) []byte {
	qlen := (priv.Q.BitLen() + 7) / 8
	out := make([]byte, 2*qlen)
	r.FillBytes(out[:qlen])
	s.FillBytes(out[qlen:])
	return out
}

func TestVerifyDSAValue(t *testing.T) {
	priv := dsaTestKey(t)
	data := []byte("<SignedInfo>dsa</SignedInfo>")
	h := sha1.Sum(data)
	r, s, err := dsa.Sign(rand.Reader, priv, h[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := encodeDSASig(priv, r, s)
	if err := verifyValue(AlgDSASHA1, &priv.PublicKey, data, sig); err != nil {
		t.Errorf("valid DSA signature rejected: %v", err)
	}
	if err := verifyValue(AlgDSASHA1, &priv.PublicKey, []byte("tampered"), sig); err == nil {
		t.Error("DSA verify accepted a tampered message")
	}
}

func TestDSAKeyPinningComparesAllComponents(t *testing.T) {
	// publicKeysEqual must compare all of P/Q/G/Y for DSA (which has no Equal method): a key
	// with a matching Y but different parameters must NOT match.
	priv := dsaTestKey(t)
	exact := &priv.PublicKey
	// Same Y, deliberately different P/Q/G.
	tampered := &dsa.PublicKey{
		Parameters: dsa.Parameters{
			P: new(big.Int).Add(priv.P, big.NewInt(2)),
			Q: priv.Q, G: priv.G,
		},
		Y: priv.Y,
	}
	if matchTrustedKey(exact, []crypto.PublicKey{tampered}) != nil {
		t.Error("DSA keys with matching Y but different parameters compared equal")
	}
	if matchTrustedKey(exact, []crypto.PublicKey{exact}) == nil {
		t.Error("identical DSA key did not match")
	}
}

func TestKeyInfoKeyValueUnsupportedKeyErrors(t *testing.T) {
	// Ed25519 has no ds:KeyValue encoding; requesting KeyValue-only must error rather than
	// silently emit an empty KeyInfo.
	kp := ed25519Key(t)
	doc := parseDoc(t, `<doc>x</doc>`)
	if _, err := (&Signer{Key: kp.priv, KeyInfo: KeyInfoKeyValue}).SignEnveloped(doc, doc.Root()); err == nil {
		t.Error("KeyInfoKeyValue with an Ed25519 key should error")
	}
}

func TestParseDSAKeyValue(t *testing.T) {
	priv := dsaTestKey(t)
	src := `<DSAKeyValue xmlns="http://www.w3.org/2000/09/xmldsig#">` +
		`<P>` + encodeCryptoBinary(priv.P) + `</P><Q>` + encodeCryptoBinary(priv.Q) + `</Q>` +
		`<G>` + encodeCryptoBinary(priv.G) + `</G><Y>` + encodeCryptoBinary(priv.Y) + `</Y></DSAKeyValue>`
	doc := parseDoc(t, src)
	pub, err := parseDSAKeyValue(etreeEl(doc.Root()))
	if err != nil {
		t.Fatal(err)
	}
	if pub.Y.Cmp(priv.Y) != 0 || pub.P.Cmp(priv.P) != 0 {
		t.Error("parsed DSAKeyValue does not match")
	}
}

func TestVerifyDSAEndToEnd(t *testing.T) {
	priv := dsaTestKey(t)
	doc := parseDoc(t, `<doc><content>dsa signed</content></doc>`)

	sig := doc.Root().Etree().CreateElement("ds:Signature")
	sig.CreateAttr("xmlns:ds", NamespaceDS)
	si := sig.CreateElement("ds:SignedInfo")
	si.CreateElement("ds:CanonicalizationMethod").CreateAttr(attrAlgorithm, string(AlgExcC14N))
	si.CreateElement("ds:SignatureMethod").CreateAttr(attrAlgorithm, string(AlgDSASHA1))
	ref := si.CreateElement("ds:Reference")
	ref.CreateAttr(attrURI, "")
	ts := ref.CreateElement("ds:Transforms")
	ts.CreateElement("ds:Transform").CreateAttr(attrAlgorithm, string(AlgEnvelopedSignature))
	ts.CreateElement("ds:Transform").CreateAttr(attrAlgorithm, string(AlgExcC14N))
	ref.CreateElement("ds:DigestMethod").CreateAttr(attrAlgorithm, string(AlgSHA256))
	ref.CreateElement("ds:DigestValue")
	sig.CreateElement("ds:SignatureValue")
	ki := sig.CreateElement("ds:KeyInfo")
	dkv := ki.CreateElement("ds:KeyValue").CreateElement("ds:DSAKeyValue")
	dkv.CreateElement("ds:P").SetText(encodeCryptoBinary(priv.P))
	dkv.CreateElement("ds:Q").SetText(encodeCryptoBinary(priv.Q))
	dkv.CreateElement("ds:G").SetText(encodeCryptoBinary(priv.G))
	dkv.CreateElement("ds:Y").SetText(encodeCryptoBinary(priv.Y))

	// Fill the reference digest and the DSA signature value.
	parsedRef, err := parseReference(ref)
	if err != nil {
		t.Fatal(err)
	}
	input, err := referenceDigestInput(parsedRef, etreeDoc(doc), nil)
	if err != nil {
		t.Fatal(err)
	}
	sum, _ := digest(AlgSHA256, input)
	childElem(ref, NamespaceDS, elemDigestValue).SetText(base64.StdEncoding.EncodeToString(sum))

	c14n, err := canonicalizeNodeSet(&nodeSet{doc: etreeDoc(doc), apex: si}, AlgExcC14N, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := sha1.Sum(c14n)
	r, s, err := dsa.Sign(rand.Reader, priv, h[:])
	if err != nil {
		t.Fatal(err)
	}
	childElem(sig, NamespaceDS, elemSignatureValue).SetText(base64.StdEncoding.EncodeToString(encodeDSASig(priv, r, s)))

	// Verify: DSA is off the default policy, so allow it explicitly, and pin the key.
	p := DefaultPolicy()
	p.Signature[AlgDSASHA1] = true
	v := &Verifier{Policy: p, TrustedKeys: []crypto.PublicKey{&priv.PublicKey}}
	if _, err := v.Verify(doc, wrapEl(sig)); err != nil {
		t.Fatalf("end-to-end DSA verify failed: %v", err)
	}
}
