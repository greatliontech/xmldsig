package xmldsig

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	"pgregory.net/rapid"

	"github.com/greatliontech/xmldsig/internal/c14n"
)

type propFixture struct {
	roots      *x509.CertPool
	rsaCert    *x509.Certificate
	rsaKey     *rsa.PrivateKey
	p256Cert   *x509.Certificate
	p256Key    *ecdsa.PrivateKey
	p384Cert   *x509.Certificate
	p384Key    *ecdsa.PrivateKey
	edCert     *x509.Certificate
	edKey      ed25519.PrivateKey
	hmacSecret []byte
}

var (
	propFixOnce sync.Once
	propFix     propFixture
)

func getPropFixture(t testing.TB) propFixture {
	t.Helper()
	propFixOnce.Do(func() {
		caKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		caTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(90001),
			Subject:               pkix.Name{CommonName: "Property Test Root CA"},
			NotBefore:             time.Unix(tEarly-7200, 0),
			NotAfter:              time.Unix(tLate+86400, 0),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
		if err != nil {
			panic(err)
		}
		caCert, err := x509.ParseCertificate(caDER)
		if err != nil {
			panic(err)
		}
		issue := func(serial int64, cn string, pub any) *x509.Certificate {
			tmpl := &x509.Certificate{
				SerialNumber: big.NewInt(serial),
				Subject:      pkix.Name{CommonName: cn},
				NotBefore:    time.Unix(tEarly-3600, 0),
				NotAfter:     time.Unix(tLate, 0),
				KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
			}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
			if err != nil {
				panic(err)
			}
			c, err := x509.ParseCertificate(der)
			if err != nil {
				panic(err)
			}
			return c
		}

		rk, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		ek256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			panic(err)
		}
		ek384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			panic(err)
		}
		edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			panic(err)
		}

		pool := x509.NewCertPool()
		pool.AddCert(caCert)
		propFix = propFixture{
			roots:      pool,
			rsaCert:    issue(90002, "Prop RSA Signer", &rk.PublicKey),
			rsaKey:     rk,
			p256Cert:   issue(90003, "Prop P256 Signer", &ek256.PublicKey),
			p256Key:    ek256,
			p384Cert:   issue(90004, "Prop P384 Signer", &ek384.PublicKey),
			p384Key:    ek384,
			edCert:     issue(90005, "Prop Ed25519 Signer", edPub),
			edKey:      edPriv,
			hmacSecret: []byte("0123456789abcdef0123456789abcdef"),
		}
	})
	return propFix
}

func drawPayloadElement(t *rapid.T) *etree.Element {
	nsChoice := rapid.IntRange(0, 2).Draw(t, "payloadNS")
	var root *etree.Element
	switch nsChoice {
	case 0:
		root = etree.NewElement("fe:Facturae")
		root.CreateAttr("xmlns:fe", "http://www.facturae.gob.es/formato/Versiones/Facturaev3_2_2.xml")
	case 1:
		root = etree.NewElement("Invoice")
		root.CreateAttr("xmlns", "urn:oasis:names:specification:ubl:schema:xsd:Invoice-2")
	default:
		root = etree.NewElement("Order")
	}
	if rapid.Bool().Draw(t, "hasCurrency") {
		root.CreateAttr("currency", rapid.SampledFrom([]string{"EUR", "USD", "A&B"}).Draw(t, "currency"))
	}
	lineCount := rapid.IntRange(1, 4).Draw(t, "lineCount")
	for i := 0; i < lineCount; i++ {
		item := root.CreateElement("Line")
		item.CreateAttr("seq", fmt.Sprintf("%d", i+1))
		item.SetText(rapid.SampledFrom([]string{
			"100.00",
			"Consulting & Hosting <v2>",
			"Importe € 1.250,50",
			"multi\nline\ttext",
		}).Draw(t, fmt.Sprintf("lineText_%d", i)))
	}
	return root
}

func TestPropertySignValidateAndPayloadBytesMetamorphic(t *testing.T) {
	fx := getPropFixture(t)

	rapid.Check(t, func(t *rapid.T) {
		payload := drawPayloadElement(t)
		c14nAlg := rapid.SampledFrom([]AlgorithmID{AlgC14N10, AlgC14N11, AlgExcC14N}).Draw(t, "c14nAlg")
		topology := rapid.IntRange(0, 2).Draw(t, "topology") // 0: enveloped, 1: enveloping ds:Object, 2: #id subtree
		keyKind := rapid.IntRange(0, 4).Draw(t, "keyKind")   // 0: RSA, 1: P256, 2: P384, 3: Ed25519, 4: HMAC
		useXAdES := keyKind != 4 && rapid.Bool().Draw(t, "useXAdES")
		prependBOM := rapid.Bool().Draw(t, "prependBOM")

		// Expected Exclusive C14N form of the unsigned payload (strips unused xmlns:ds from ds:Object
		// while checking exact tag, utilized namespaces, attributes, and text across all topologies).
		wantExcC14N, err := c14n.Canonicalize(c14n.Options{Version: c14n.Exclusive}, payload)
		if err != nil {
			t.Fatal(err)
		}

		signer := &Signer{Canonicalization: c14nAlg}
		verifier := &Verifier{Roots: fx.roots, Now: fixedNow(tNow)}
		switch keyKind {
		case 0:
			signer.Key = fx.rsaKey
			signer.Certs = []*x509.Certificate{fx.rsaCert}
			if rapid.Bool().Draw(t, "rsaPSS") {
				signer.SignatureMethod = AlgRSAPSSSHA256
			}
		case 1:
			signer.Key = fx.p256Key
			signer.Certs = []*x509.Certificate{fx.p256Cert}
		case 2:
			signer.Key = fx.p384Key
			signer.Certs = []*x509.Certificate{fx.p384Cert}
		case 3:
			signer.Key = fx.edKey
			signer.Certs = []*x509.Certificate{fx.edCert}
		case 4:
			signer.Key = fx.hmacSecret
			signer.SignatureMethod = AlgHMACSHA256
			p := DefaultPolicy()
			p.Signature[AlgHMACSHA256] = true
			verifier.Policy = p
			verifier.KeyFunc = func(_ *KeyInfo, _ AlgorithmID) (crypto.PublicKey, error) {
				return fx.hmacSecret, nil
			}
		}
		if useXAdES {
			signer.XAdES = &XAdESProperties{
				SigningTime:          time.Unix(tEarly, 0),
				SigningCertificateV1: rapid.Bool().Draw(t, "v1Cert"),
			}
		}

		var doc *Document
		switch topology {
		case 0:
			// Enveloped signature on document root.
			ed := etree.NewDocument()
			ed.SetRoot(payload.Copy())
			doc = FromEtree(ed)
			if _, err := signer.SignEnveloped(doc, doc.Root()); err != nil {
				t.Fatalf("SignEnveloped failed: %v", err)
			}
		case 1:
			// Enveloping signature wrapping payload in <ds:Object>.
			var err error
			doc, err = signer.SignEnveloping(FromEtreeElement(payload.Copy()))
			if err != nil {
				t.Fatalf("SignEnveloping failed: %v", err)
			}
			// Under Exclusive C14N, ancestor xml:lang / xmlns:evil attributes on <ds:Signature> are
			// NOT covered by the reference digest, so verification still succeeds and PayloadBytes
			// must NEVER leak them onto the extracted payload!
			if c14nAlg == AlgExcC14N && rapid.Bool().Draw(t, "injectUnsignedSigAttrs") {
				sigRoot := etreeDoc(doc).Root()
				sigRoot.CreateAttr("xml:lang", "attacker-unsigned")
				sigRoot.CreateAttr("xmlns:evil", "urn:evil")
			}
		case 2:
			// Same-document #id subtree inside an outer envelope carrying distracting sibling data.
			ed := etree.NewDocument()
			env := ed.CreateElement("Envelope")
			env.CreateElement("UnsignedHeader").SetText("distractor")
			target := payload.Copy()
			target.CreateAttr(attrID, "signed-payload")
			env.AddChild(target)
			doc = FromEtree(ed)
			if _, err := signer.Sign(doc, &Request{
				Parent: doc.Root(),
				References: []RefSpec{{
					URI:        "#signed-payload",
					Transforms: []TransformSpec{{Algorithm: c14nAlg}},
				}},
			}); err != nil {
				t.Fatalf("Sign(#signed-payload) failed: %v", err)
			}
		}

		wire, err := doc.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		if prependBOM {
			wire = append([]byte{0xEF, 0xBB, 0xBF}, wire...)
		}

		parsed, err := Parse(wire)
		if err != nil {
			t.Fatalf("Parse(signed wire) failed: %v", err)
		}
		sigs := FindSignatures(parsed.Root())
		if len(sigs) != 1 {
			t.Fatalf("FindSignatures = %d, want 1", len(sigs))
		}

		var res *Result
		if useXAdES {
			rep := verifier.Validate(parsed, sigs[0], ProcessBasic)
			if rep.Indication != Passed || rep.XAdES == nil || rep.SigningCert == nil {
				t.Fatalf("Validate = %s/%s (%s)", rep.Indication, rep.SubIndication, rep.Detail)
			}
			res = rep.XAdES.Result
		} else {
			res, err = verifier.Verify(parsed, sigs[0])
			if err != nil {
				t.Fatalf("Verify failed: %v", err)
			}
		}

		dataRefs := res.DataReferences()
		if len(dataRefs) != 1 {
			t.Fatalf("DataReferences = %d, want 1", len(dataRefs))
		}
		gotBytes, err := dataRefs[0].PayloadBytes()
		if err != nil {
			t.Fatalf("PayloadBytes failed: %v", err)
		}
		if strings.Contains(string(gotBytes), "SignatureValue") || strings.Contains(string(gotBytes), "attacker-unsigned") {
			t.Fatalf("PayloadBytes leaked signature markup or unsigned attributes: %s", gotBytes)
		}

		gotDoc, err := Parse(gotBytes)
		if err != nil {
			t.Fatalf("Parse(PayloadBytes) failed: %v\ngotBytes=%s", err, gotBytes)
		}
		if topology == 0 || topology == 1 {
			reCanon, err := c14n.Canonicalize(c14n.Options{Version: c14n.Exclusive}, etreeDoc(gotDoc).Root())
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(reCanon, wantExcC14N) {
				t.Fatalf("extracted payload Exclusive-C14N mismatch:\n got=%s\nwant=%s", reCanon, wantExcC14N)
			}
		}
	})
}

func TestPropertyUniversalTamperAndWrappingRejection(t *testing.T) {
	fx := getPropFixture(t)
	verifier := &Verifier{Roots: fx.roots, Now: fixedNow(tNow)}

	rapid.Check(t, func(t *rapid.T) {
		ed := etree.NewDocument()
		env := ed.CreateElement("Envelope")
		payload := drawPayloadElement(t)
		payload.CreateAttr(attrID, "pay-1")
		env.AddChild(payload)
		doc := FromEtree(ed)

		signer := &Signer{
			Key:   fx.rsaKey,
			Certs: []*x509.Certificate{fx.rsaCert},
			XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0)},
		}
		sigEl, err := signer.Sign(doc, &Request{
			Parent: doc.Root(),
			References: []RefSpec{{
				URI:        "#pay-1",
				Transforms: []TransformSpec{{Algorithm: AlgExcC14N}},
			}},
		})
		if err != nil {
			t.Fatal(err)
		}

		// Draw a tamper or signature-wrapping attack!
		attack := rapid.IntRange(0, 5).Draw(t, "attack")
		switch attack {
		case 0:
			// Mutate signed Line text.
			line := payload.SelectElement("Line")
			line.SetText(line.Text() + "-TAMPERED")
		case 1:
			// Add/mutate an attribute on the signed payload element.
			payload.CreateAttr("tampered", "1")
		case 2:
			// Rename signed element tag.
			payload.Tag = "TamperedOrder"
		case 3:
			// Inject a duplicate Id="pay-1" decoy element elsewhere in the document.
			decoy := env.CreateElement("Decoy")
			decoy.CreateAttr(attrID, "pay-1")
			decoy.SetText("999999.00")
		case 4:
			// Inject a duplicate xades:SignedProperties or xades:QualifyingProperties container.
			qp := findQualifyingProperties(etreeEl(sigEl))
			spCopy := xadesChild(qp, "SignedProperties").Copy()
			spCopy.RemoveAttr(attrID)
			spCopy.CreateAttr(attrID, "dup-sp")
			qp.AddChild(spCopy)
		case 5:
			// XSW relocation without duplicate ID: move the genuine signed #pay-1 into an unsigned
			// wrapper while placing an unsigned decoy <Order><Line>999999</Line></Order> at the
			// top of <Envelope>. Even if core verification succeeds over #pay-1, PayloadBytes()
			// MUST return ONLY the signed payload and NEVER the decoy!
			env.RemoveChild(payload)
			decoy := etree.NewElement(payload.Tag)
			decoy.CreateElement("Line").SetText("ATTACKER-DECOY-999999")
			env.InsertChildAt(0, decoy)
			wrapper := env.CreateElement("UnsignedStash")
			wrapper.AddChild(payload)

			rep := verifier.Validate(doc, sigEl, ProcessBasic)
			if rep.Indication == Passed {
				got, err := rep.XAdES.DataReferences()[0].PayloadBytes()
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(got), "ATTACKER-DECOY-999999") {
					t.Fatalf("XSW decoy read via PayloadBytes: %s", got)
				}
			}
			return
		}

		if _, err := verifier.Verify(doc, sigEl); err == nil && attack != 4 {
			t.Fatalf("attack=%d: Verify succeeded on tampered/wrapped document", attack)
		}
		if _, err := verifier.VerifyXAdES(doc, sigEl); err == nil {
			t.Fatalf("attack=%d: VerifyXAdES succeeded on tampered/wrapped document", attack)
		}
		if rep := verifier.Validate(doc, sigEl, ProcessBasic); rep.Indication == Passed || rep.XAdES != nil {
			t.Fatalf("attack=%d: Validate = %s/%s XAdES=%v", attack, rep.Indication, rep.SubIndication, rep.XAdES)
		}
	})
}

func TestPropertyCryptoBinaryMinimalBigEndian(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		// Generate positive big-endian bytes whose high-order byte is non-zero (1..255), including
		// high-bit-set bytes (>= 0x80) where ASN.1 INTEGER would prepend 0x00.
		firstByte := byte(rapid.IntRange(1, 255).Draw(t, "firstByte"))
		tail := rapid.SliceOfN(rapid.Byte(), 0, 256).Draw(t, "tail")
		minimal := append([]byte{firstByte}, tail...)
		want := new(big.Int).SetBytes(minimal)

		// 1. Minimal big-endian round-trips identically through encodeCryptoBinary -> parseCryptoBinary.
		enc := encodeCryptoBinary(want)
		got, err := parseCryptoBinary(enc)
		if err != nil {
			t.Fatalf("parseCryptoBinary(encodeCryptoBinary(%x)) failed: %v", minimal, err)
		}
		if got.Cmp(want) != 0 {
			t.Fatalf("CryptoBinary round-trip mismatch: got %x, want %x", got.Bytes(), want.Bytes())
		}

		// 2. Prepending 1..4 leading 0x00 bytes MUST be rejected per xmldsig-core1 §4.5!
		zeroCount := rapid.IntRange(1, 4).Draw(t, "zeroCount")
		padded := append(make([]byte, zeroCount), minimal...)
		paddedB64 := base64.StdEncoding.EncodeToString(padded)
		if _, err := parseCryptoBinary(paddedB64); err == nil {
			t.Fatalf("parseCryptoBinary accepted %d leading 0x00 byte(s)", zeroCount)
		}
	})

	if _, err := parseCryptoBinary(""); err == nil {
		t.Fatal("parseCryptoBinary accepted empty string")
	}
	if _, err := parseCryptoBinary(base64.StdEncoding.EncodeToString([]byte{0})); err == nil {
		t.Fatal("parseCryptoBinary accepted single 0x00 byte")
	}
}
