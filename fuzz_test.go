package xmldsig

import (
	"bytes"
	"crypto/x509"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/beevik/etree"
)

func FuzzParseAndCanonicalize(f *testing.F) {
	for _, seed := range []string{
		`<doc xmlns="http://example.com"><item Id="i1">hello</item></doc>`,
		"\xEF\xBB\xBF<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc a=\"1\t2\r\n3\"/>",
		"\xEF\xBB\xBF\xEF\xBB\xBF<doc/>",
		"<!DOCTYPE doc><doc/>",
		`<doc xmlns:p1="urn:a" xmlns:p2="urn:a" p1:k="1" p2:k="2"/>`,
		`<a/><b/>`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		doc, err := Parse(data, WithLimits(32, 1024))
		if !utf8.Valid(data) && err == nil {
			t.Fatalf("Parse accepted invalid UTF-8")
		}
		if bytes.HasPrefix(data, []byte("\xEF\xBB\xBF\xEF\xBB\xBF")) && err == nil {
			t.Fatalf("Parse accepted double UTF-8 BOM")
		}
		if err != nil {
			return
		}
		if doc == nil || doc.Root() == nil {
			t.Fatal("Parse succeeded with nil document or root")
		}
		for _, alg := range []AlgorithmID{AlgC14N10, AlgC14N11, AlgExcC14N} {
			c, err := NewCanonicalizer(alg)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = c.Canonicalize(doc.Root())
		}
	})
}

func FuzzParseSignatureAndValidate(f *testing.F) {
	fx := getPropFixture(f)

	// Seed corpus with valid signed DSig, XAdES-BES, Enveloping ds:Object, CounterSignature, and malformed XML.
	docBES, _ := ParseString(`<fe:Facturae xmlns:fe="http://www.facturae.gob.es/formato/Versiones/Facturaev3_2_2.xml"><Total>121.00</Total></fe:Facturae>`)
	sigBES, err := (&Signer{
		Key:   fx.rsaKey,
		Certs: []*x509.Certificate{fx.rsaCert},
		XAdES: &XAdESProperties{SigningTime: time.Unix(tEarly, 0)},
	}).SignEnveloped(docBES, docBES.Root())
	if err == nil {
		_, _ = (&Signer{Key: fx.p256Key, Certs: []*x509.Certificate{fx.p256Cert}}).CounterSign(docBES, sigBES)
		if b, err := docBES.Bytes(); err == nil {
			f.Add(b)
		}
	}

	payloadEl := etree.NewElement("Order")
	payloadEl.SetText("enveloping-seed")
	if docEnv, err := (&Signer{Key: fx.p256Key, Certs: []*x509.Certificate{fx.p256Cert}}).SignEnveloping(FromEtreeElement(payloadEl)); err == nil {
		if b, err := docEnv.Bytes(); err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte(`<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo/><ds:SignatureValue>@@@</ds:SignatureValue></ds:Signature>`))

	v := &Verifier{
		Roots:  fx.roots,
		Policy: FacturaePolicy(true),
		Now:    fixedNow(tNow),
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		doc, err := Parse(data, WithLimits(32, 1024))
		if err != nil {
			return
		}
		sigs := FindSignatures(doc.Root())
		if len(sigs) > 4 {
			sigs = sigs[:4]
		}
		for _, sig := range sigs {
			_, _ = ParseSignature(sig)
			_ = CheckBaseline(sig, BaselineBB)
			_, _ = DetectBaseline(sig)
			_, _ = v.Verify(doc, sig)
			_, _ = v.VerifyXAdES(doc, sig)

			rep := v.Validate(doc, sig, ProcessBasic)
			if rep.Indication == Passed && (rep.SigningCert == nil || rep.XAdES == nil) {
				t.Fatalf("Validate returned Passed without SigningCert or XAdES")
			}
			_ = v.Validate(doc, sig, ProcessArchival)
			_ = v.VerifyCounterSignatures(doc, sig)
		}
	})
}

func FuzzPayloadBytes(f *testing.F) {
	f.Add([]byte(`<ds:Object xmlns:ds="http://www.w3.org/2000/09/xmldsig#" xmlns:fe="urn:fe" xml:id="o1"><fe:Facturae><Amount>10</Amount></fe:Facturae></ds:Object>`), uint8(0))
	f.Add([]byte(`<Invoice><Amount>42</Amount></Invoice>`), uint8(1))
	f.Add([]byte(`raw-decoded-bytes`), uint8(2))
	f.Add([]byte(`<ds:Object xmlns:ds="http://www.w3.org/2000/09/xmldsig#" MimeType="application/pdf">JVBERi0=</ds:Object>`), uint8(0))

	objEl := etree.NewElement("ds:Object")
	objEl.CreateAttr("xmlns:ds", NamespaceDS)
	wrappedObj := FromEtreeElement(objEl)

	f.Fuzz(func(t *testing.T, data []byte, mode uint8) {
		if len(data) > 8192 {
			return
		}
		orig := bytes.Clone(data)
		var vr *ValidatedReference
		switch mode % 3 {
		case 0:
			// Enveloping ds:Object reference without AlgBase64.
			vr = &ValidatedReference{
				Reference:   &Reference{URI: "#o1", HasURI: true},
				Element:     wrappedObj,
				DigestInput: bytes.Clone(data),
			}
		case 1:
			// Enveloped whole-document reference.
			vr = &ValidatedReference{
				Reference: &Reference{
					URI:        "",
					HasURI:     true,
					Transforms: []Transform{{Algorithm: AlgEnvelopedSignature}},
				},
				DigestInput: bytes.Clone(data),
			}
		default:
			// AlgBase64 octet reference.
			vr = &ValidatedReference{
				Reference: &Reference{
					URI:        "#b64",
					HasURI:     true,
					Transforms: []Transform{{Algorithm: AlgBase64}},
				},
				DigestInput: bytes.Clone(data),
			}
		}

		out, err := vr.PayloadBytes()
		if err != nil {
			if errors.Is(err, ErrSignatureInvalid) {
				t.Fatalf("unexpected signature error from PayloadBytes: %v", err)
			}
			return
		}
		// Mutating returned slice must never mutate vr.DigestInput.
		if len(out) > 0 {
			out[0] ^= 0xff
			if !bytes.Equal(vr.DigestInput, orig) {
				t.Fatal("mutating PayloadBytes output mutated ValidatedReference.DigestInput")
			}
			out[0] ^= 0xff
		}
		if mode%3 == 0 {
			parsed, err := Parse(out, WithLimits(32, 1024))
			if err != nil || parsed.Root() == nil {
				t.Fatalf("enveloping ds:Object PayloadBytes returned non-parseable XML: %v\nout=%s", err, out)
			}
			if strings.Contains(string(out), `xml:id="o1"`) {
				t.Fatalf("enveloping ds:Object PayloadBytes inherited xml:id=\"o1\": %s", out)
			}
		}
	})
}
