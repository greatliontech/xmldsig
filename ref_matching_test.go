package xmldsig

import (
	"crypto/x509"
	"encoding/base64"
	"testing"
	"time"

	"github.com/beevik/etree"
	"golang.org/x/crypto/ocsp"
)

// Build→match round-trips + mismatch/edge cases for the XAdES-C reference matchers (xades_lt.go). A
// reference must match its OWN value and only its own value (INV-XADES-REF-VALUE-MATCH): a false match
// would let a substituted certificate/CRL/OCSP satisfy a reference it does not correspond to.

// nsWrap binds the xades/xades141/ds prefixes on a freshly-built reference element (as the production
// QualifyingProperties does), so xadesChild/childElem can resolve them by namespace URI. Returns el.
func nsWrap(el *etree.Element) *etree.Element {
	root := etree.NewDocument().CreateElement("w")
	root.CreateAttr("xmlns:xades", NamespaceXAdES)
	root.CreateAttr("xmlns:xades141", NamespaceXAdES141)
	root.CreateAttr("xmlns:ds", NamespaceDS)
	root.AddChild(el)
	return el
}

func TestCertRefMatchesCert(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, _ := testLeaf(t, ca, caKey)
	other, _ := issuedCert(t, "Other Leaf", 99, false, ca, caKey, time.Unix(leafNB, 0), time.Unix(leafNA, 0))

	for _, v1 := range []bool{false, true} {
		form := "IssuerSerialV2"
		if v1 {
			form = "IssuerSerial(V1)"
		}
		ref, err := buildCert(leaf, AlgSHA256, v1)
		if err != nil {
			t.Fatal(err)
		}
		nsWrap(ref)
		if ok, err := certRefMatchesCert(ref, leaf); err != nil || !ok {
			t.Errorf("%s: ref must match its own certificate (ok=%v err=%v)", form, ok, err)
		}
		if ok, err := certRefMatchesCert(ref, other); err != nil || ok {
			t.Errorf("%s: ref must NOT match a different certificate (ok=%v err=%v)", form, ok, err)
		}
	}

	// A Cert ref with neither IssuerSerial nor IssuerSerialV2 → no confident match.
	if ok, err := certRefMatchesCert(etree.NewElement("xades:Cert"), leaf); err != nil || ok {
		t.Errorf("Cert ref with no identifier must not match (ok=%v err=%v)", ok, err)
	}
	// A V1 ref missing the serial child → no match.
	v1ref, _ := buildCert(leaf, AlgSHA256, true)
	nsWrap(v1ref)
	if is := xadesChild(v1ref, "IssuerSerial"); is != nil {
		if sn := childElem(is, NamespaceDS, "X509SerialNumber"); sn != nil {
			is.RemoveChild(sn)
		}
	}
	if ok, _ := certRefMatchesCert(v1ref, leaf); ok {
		t.Error("V1 ref missing X509SerialNumber must not match")
	}
	// A V2 ref carrying an unparsable identifier → not a confident match, and not an error.
	v2ref, _ := buildCert(leaf, AlgSHA256, false)
	nsWrap(v2ref)
	xadesChild(v2ref, "IssuerSerialV2").SetText("!!!not base64!!!")
	if ok, err := certRefMatchesCert(v2ref, leaf); err != nil || ok {
		t.Errorf("unparsable IssuerSerialV2 must be a non-match with no error (ok=%v err=%v)", ok, err)
	}
}

func TestCRLRefMatchesCRL(t *testing.T) {
	ca, caKey := testCA(t)
	crlDER := testCRL(t, ca, caKey)
	crl, err := x509.ParseRevocationList(crlDER)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := buildCRLRef(crlDER, AlgSHA256)
	if err != nil {
		t.Fatal(err)
	}
	nsWrap(ref)
	if !crlRefMatchesCRL(ref, crl) {
		t.Error("CRLRef must match its own CRL")
	}
	// Wrong CRL number → no match (an issuer publishes many CRLs).
	id := xadesChild(ref, "CRLIdentifier")
	num := xadesChild(id, "Number")
	orig := num.Text()
	num.SetText("999999")
	if crlRefMatchesCRL(ref, crl) {
		t.Error("CRLRef with a different Number must not match")
	}
	num.SetText(orig)
	// Missing Number child → no match.
	id.RemoveChild(num)
	if crlRefMatchesCRL(ref, crl) {
		t.Error("CRLRef missing Number must not match")
	}
	// No CRLIdentifier at all → no match.
	if crlRefMatchesCRL(etree.NewElement("xades:CRLRef"), crl) {
		t.Error("CRLRef with no CRLIdentifier must not match")
	}
}

func TestOCSPRefMatchesResponse(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, _ := testLeaf(t, ca, caKey)
	ocspDER := testOCSP(t, ca, caKey, leaf.SerialNumber)
	resp, err := ocsp.ParseResponse(ocspDER, nil)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := buildOCSPRef(ocspDER, AlgSHA256)
	if err != nil {
		t.Fatal(err)
	}
	nsWrap(ref)
	// ByName round-trip (ocsp.CreateResponse with the CA as responder emits a responder name).
	if !ocspRefMatchesResponse(ref, resp) {
		t.Error("OCSPRef must match its own response (ByName)")
	}
	// Wrong ProducedAt → no match.
	id := xadesChild(ref, "OCSPIdentifier")
	pa := xadesChild(id, "ProducedAt")
	orig := pa.Text()
	pa.SetText(resp.ProducedAt.Add(time.Hour).UTC().Format(time.RFC3339))
	if ocspRefMatchesResponse(ref, resp) {
		t.Error("OCSPRef with a different ProducedAt must not match")
	}
	pa.SetText(orig)
	// Missing ProducedAt → no match.
	id.RemoveChild(pa)
	if ocspRefMatchesResponse(ref, resp) {
		t.Error("OCSPRef missing ProducedAt must not match")
	}
	// No OCSPIdentifier at all → no match.
	if ocspRefMatchesResponse(etree.NewElement("xades:OCSPRef"), resp) {
		t.Error("OCSPRef with no OCSPIdentifier must not match")
	}

	// ByKey branch: a response identified by responder key hash, matched against a hand-built ByKey ref.
	keyHash := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02}
	byKeyResp := &ocsp.Response{ProducedAt: time.Unix(1600000000, 0), ResponderKeyHash: keyHash}
	byKeyRef := nsWrap(etree.NewElement("xades:OCSPRef"))
	bkID := byKeyRef.CreateElement("xades:OCSPIdentifier")
	bkID.CreateElement("xades:ProducedAt").SetText(byKeyResp.ProducedAt.UTC().Format(time.RFC3339))
	bkID.CreateElement("xades:ResponderID").CreateElement("xades:ByKey").SetText(base64.StdEncoding.EncodeToString(keyHash))
	if !ocspRefMatchesResponse(byKeyRef, byKeyResp) {
		t.Error("ByKey OCSPRef must match a response with the same responder key hash")
	}
	// Wrong key hash → no match.
	xadesChild(xadesChild(bkID, "ResponderID"), "ByKey").SetText(base64.StdEncoding.EncodeToString([]byte{0x00}))
	if ocspRefMatchesResponse(byKeyRef, byKeyResp) {
		t.Error("ByKey OCSPRef with a different key hash must not match")
	}
}
