package xmldsig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"testing"

	"github.com/beevik/etree"
)

// parseKV parses an XML fragment (with the ds + dsig11 prefixes declared) and returns its first child
// element — the KeyValue element under test, with namespaces bound as in a real signature.
func parseKV(t *testing.T, inner string) *etree.Element {
	t.Helper()
	doc := parseDoc(t, `<w xmlns:ds="`+NamespaceDS+`" xmlns:dsig11="`+NamespaceDSig11+`">`+inner+`</w>`)
	kids := doc.Root().Etree().ChildElements()
	if len(kids) == 0 {
		t.Fatal("no child element parsed")
	}
	return kids[0]
}

// These exercise the REJECTION paths of the KeyValue parsers (cryptobinary.go) — parsing of
// attacker-supplied public-key material, where a missing/malformed/out-of-range field must produce an
// error, never a panic or a silently-accepted bogus key. The happy paths live in keyinfo_test.go.

func TestParseRSAKeyValueErrorPaths(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	mod := encodeCryptoBinary(key.N)
	exp := encodeCryptoBinary(big.NewInt(int64(key.E)))
	kv := func(inner string) *etree.Element { return parseKV(t, "<ds:RSAKeyValue>"+inner+"</ds:RSAKeyValue>") }

	pk, err := parseRSAKeyValue(kv("<ds:Modulus>" + mod + "</ds:Modulus><ds:Exponent>" + exp + "</ds:Exponent>"))
	if err != nil || pk.N.Cmp(key.N) != 0 || pk.E != key.E {
		t.Fatalf("valid RSAKeyValue round-trip: pk=%v err=%v", pk, err)
	}

	huge := encodeCryptoBinary(new(big.Int).Lsh(big.NewInt(1), 40)) // > 2^31-1
	for _, tc := range []struct{ name, inner string }{
		{"missing Modulus", "<ds:Exponent>" + exp + "</ds:Exponent>"},
		{"missing Exponent", "<ds:Modulus>" + mod + "</ds:Modulus>"},
		{"bad base64 Modulus", "<ds:Modulus>@@@</ds:Modulus><ds:Exponent>" + exp + "</ds:Exponent>"},
		{"bad base64 Exponent", "<ds:Modulus>" + mod + "</ds:Modulus><ds:Exponent>@@@</ds:Exponent>"},
		{"Exponent too small", "<ds:Modulus>" + mod + "</ds:Modulus><ds:Exponent>" + encodeCryptoBinary(big.NewInt(2)) + "</ds:Exponent>"},
		{"Exponent too large", "<ds:Modulus>" + mod + "</ds:Modulus><ds:Exponent>" + huge + "</ds:Exponent>"},
		{"zero Modulus", "<ds:Modulus>" + encodeCryptoBinary(big.NewInt(0)) + "</ds:Modulus><ds:Exponent>" + exp + "</ds:Exponent>"},
	} {
		if pk, err := parseRSAKeyValue(kv(tc.inner)); err == nil {
			t.Errorf("%s: expected an error, got pk=%v", tc.name, pk)
		}
	}
}

func TestParseECKeyValueErrorPaths(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kEC, err := key.PublicKey.ECDH() // uncompressed point bytes, no deprecated elliptic.Marshal
	if err != nil {
		t.Fatal(err)
	}
	point := base64.StdEncoding.EncodeToString(kEC.Bytes())
	const p256 = "urn:oid:1.2.840.10045.3.1.7"
	kv := func(inner string) *etree.Element {
		return parseKV(t, "<dsig11:ECKeyValue>"+inner+"</dsig11:ECKeyValue>")
	}

	pub, err := parseECKeyValue(kv(`<dsig11:NamedCurve URI="` + p256 + `"/><dsig11:PublicKey>` + point + `</dsig11:PublicKey>`))
	if err != nil {
		t.Fatalf("valid ECKeyValue: err=%v", err)
	}
	if pubEC, err := pub.ECDH(); err != nil || !bytes.Equal(pubEC.Bytes(), kEC.Bytes()) {
		t.Fatalf("parsed ECKeyValue point does not round-trip: err=%v", err)
	}

	for _, tc := range []struct{ name, inner string }{
		{"missing NamedCurve", `<dsig11:PublicKey>` + point + `</dsig11:PublicKey>`},
		{"unsupported NamedCurve", `<dsig11:NamedCurve URI="urn:oid:9.9.9"/><dsig11:PublicKey>` + point + `</dsig11:PublicKey>`},
		{"missing PublicKey", `<dsig11:NamedCurve URI="` + p256 + `"/>`},
		{"bad base64 PublicKey", `<dsig11:NamedCurve URI="` + p256 + `"/><dsig11:PublicKey>@@@</dsig11:PublicKey>`},
		{"point not on curve", `<dsig11:NamedCurve URI="` + p256 + `"/><dsig11:PublicKey>` + base64.StdEncoding.EncodeToString([]byte{0x04, 0x01, 0x02, 0x03}) + `</dsig11:PublicKey>`},
	} {
		if pub, err := parseECKeyValue(kv(tc.inner)); err == nil {
			t.Errorf("%s: expected an error, got pub=%v", tc.name, pub)
		}
	}
}

func TestParseDSAKeyValueErrorPaths(t *testing.T) {
	b := func(i int64) string { return encodeCryptoBinary(big.NewInt(i)) }
	kv := func(inner string) *etree.Element { return parseKV(t, "<ds:DSAKeyValue>"+inner+"</ds:DSAKeyValue>") }
	for _, tc := range []struct{ name, inner string }{
		{"missing P", "<ds:Q>" + b(11) + "</ds:Q><ds:G>" + b(4) + "</ds:G><ds:Y>" + b(9) + "</ds:Y>"},
		{"missing Q", "<ds:P>" + b(23) + "</ds:P><ds:G>" + b(4) + "</ds:G><ds:Y>" + b(9) + "</ds:Y>"},
		{"missing G", "<ds:P>" + b(23) + "</ds:P><ds:Q>" + b(11) + "</ds:Q><ds:Y>" + b(9) + "</ds:Y>"},
		{"missing Y", "<ds:P>" + b(23) + "</ds:P><ds:Q>" + b(11) + "</ds:Q><ds:G>" + b(4) + "</ds:G>"},
		{"bad base64 P", "<ds:P>@@@</ds:P><ds:Q>" + b(11) + "</ds:Q><ds:G>" + b(4) + "</ds:G><ds:Y>" + b(9) + "</ds:Y>"},
	} {
		if pub, err := parseDSAKeyValue(kv(tc.inner)); err == nil {
			t.Errorf("%s: expected an error, got pub=%v", tc.name, pub)
		}
	}
}
