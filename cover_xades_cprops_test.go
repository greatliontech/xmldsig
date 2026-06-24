package xmldsig

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"testing"
	"time"

	"github.com/beevik/etree"
)

// These tests target the UNCOVERED rejection / edge branches of five functions; the happy paths
// are covered elsewhere. Each branch is independently mutation-verified (see the task report).

// ---- parseDigestElement (xades_c.go) ----

// xccovDigestEl builds a xades digest container (CertDigest-shaped) holding the supplied
// ds:DigestMethod (algorithm) and ds:DigestValue (raw text) children — either may be omitted by
// passing the zero string for that knob via the explicit-presence flags.
func xccovDigestEl(t *testing.T, withMethod, withValue bool, dvText string) *etree.Element {
	t.Helper()
	el := etree.NewElement("xades:CertDigest")
	el.CreateAttr("xmlns:xades", NamespaceXAdES)
	el.CreateAttr("xmlns:ds", NamespaceDS)
	if withMethod {
		el.CreateElement("ds:DigestMethod").CreateAttr(attrAlgorithm, string(AlgSHA256))
	}
	if withValue {
		el.CreateElement("ds:DigestValue").SetText(dvText)
	}
	return el
}

func TestXccovParseDigestElementBranches(t *testing.T) {
	t.Run("nil element", func(t *testing.T) {
		if _, _, err := parseDigestElement(nil); err == nil {
			t.Error("nil digest element should error")
		}
	})
	t.Run("missing DigestMethod", func(t *testing.T) {
		if _, _, err := parseDigestElement(xccovDigestEl(t, false, true, "AAAA")); err == nil {
			t.Error("digest element without DigestMethod should error")
		}
	})
	t.Run("missing DigestValue", func(t *testing.T) {
		if _, _, err := parseDigestElement(xccovDigestEl(t, true, false, "")); err == nil {
			t.Error("digest element without DigestValue should error")
		}
	})
	t.Run("invalid base64 DigestValue", func(t *testing.T) {
		// "@@@" is not valid base64; decodeBase64 must propagate the error.
		if _, _, err := parseDigestElement(xccovDigestEl(t, true, true, "@@@")); err == nil {
			t.Error("non-base64 DigestValue should error")
		}
	})
	t.Run("well-formed parses", func(t *testing.T) {
		// Guards the mutations: a complete, valid element must NOT error and must decode.
		dm, dv, err := parseDigestElement(xccovDigestEl(t, true, true, "AAAA"))
		if err != nil {
			t.Fatalf("well-formed digest element errored: %v", err)
		}
		if dm != AlgSHA256 || len(dv) == 0 {
			t.Errorf("decoded method/value = %q / %x", dm, dv)
		}
	})
}

// ---- buildOCSPRef (xades_c.go) ----

func TestXccovBuildOCSPRefMalformed(t *testing.T) {
	// A DER that is not a parseable OCSP response must make ocsp.ParseResponse fail.
	if _, err := buildOCSPRef([]byte{0x30, 0x00}, AlgSHA256); err == nil {
		t.Error("malformed OCSP DER should error")
	}
}

// xccov ASN.1 mirrors of the (unexported) golang.org/x/crypto/ocsp wire types, sufficient to
// hand-build a ByKey (KeyHash ResponderID) OCSP response. ocsp.ParseResponse(der, nil) skips all
// signature verification (no embedded cert, nil issuer), so an unsigned dummy parses.
var xccovOIDOCSPBasic = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
var xccovOIDSHA1 = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
var xccovOIDSHA256RSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}

type xccovCertID struct {
	HashAlgorithm pkix.AlgorithmIdentifier
	NameHash      []byte
	IssuerKeyHash []byte
	SerialNumber  *big.Int
}

type xccovSingleResponse struct {
	CertID     xccovCertID
	Good       asn1.Flag `asn1:"tag:0,optional"`
	ThisUpdate time.Time `asn1:"generalized"`
}

type xccovResponseData struct {
	RawResponderID asn1.RawValue
	ProducedAt     time.Time `asn1:"generalized"`
	Responses      []xccovSingleResponse
}

type xccovBasicResponse struct {
	TBSResponseData    xccovResponseData
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          asn1.BitString
}

type xccovResponseBytes struct {
	ResponseType asn1.ObjectIdentifier
	Response     []byte
}

type xccovResponseASN1 struct {
	Status   asn1.Enumerated
	Response xccovResponseBytes `asn1:"explicit,tag:0,optional"`
}

// xccovByKeyOCSPDER hand-builds a successful, unsigned OCSP response whose ResponderID is the
// ByKey CHOICE ([2] KeyHash), exercising buildOCSPRef's ByKey branch.
func xccovByKeyOCSPDER(t *testing.T, keyHash []byte) []byte {
	t.Helper()
	khDER, err := asn1.Marshal(keyHash) // KeyHash ::= OCTET STRING
	if err != nil {
		t.Fatal(err)
	}
	rid := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, IsCompound: true, Bytes: khDER}
	when := time.Unix(1600000000, 0).UTC()
	br := xccovBasicResponse{
		TBSResponseData: xccovResponseData{
			RawResponderID: rid,
			ProducedAt:     when,
			Responses: []xccovSingleResponse{{
				CertID: xccovCertID{
					HashAlgorithm: pkix.AlgorithmIdentifier{Algorithm: xccovOIDSHA1},
					NameHash:      []byte{0xaa},
					IssuerKeyHash: []byte{0xbb},
					SerialNumber:  big.NewInt(7),
				},
				Good:       asn1.Flag(true),
				ThisUpdate: when,
			}},
		},
		SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: xccovOIDSHA256RSA},
		Signature:          asn1.BitString{Bytes: []byte{0}, BitLength: 8},
	}
	brDER, err := asn1.Marshal(br)
	if err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(xccovResponseASN1{
		Status:   0,
		Response: xccovResponseBytes{ResponseType: xccovOIDOCSPBasic, Response: brDER},
	})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestXccovBuildOCSPRefByKey(t *testing.T) {
	keyHash := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}
	der := xccovByKeyOCSPDER(t, keyHash)

	ref, err := buildOCSPRef(der, AlgSHA256)
	if err != nil {
		t.Fatalf("buildOCSPRef on a ByKey response: %v", err)
	}
	// nsWrap binds the xades/ds prefixes so xadesChild resolves the freshly-built element.
	rid := xadesChild(xadesChild(nsWrap(ref), "OCSPIdentifier"), "ResponderID")
	if rid == nil {
		t.Fatal("ResponderID not built")
	}
	// ByKey branch: ResponderID carries ByKey (base64 of the key hash), never ByName.
	if byName := xadesChild(rid, "ByName"); byName != nil {
		t.Errorf("ByKey response produced a ByName ResponderID: %q", byName.Text())
	}
	byKey := xadesChild(rid, "ByKey")
	if byKey == nil {
		t.Fatal("ByKey ResponderID not built")
	}
	if got := byKey.Text(); got != base64.StdEncoding.EncodeToString(keyHash) {
		t.Errorf("ByKey value = %q, want base64 of the key hash", got)
	}
}

// ---- buildDataObjectFormat (xades_properties.go) ----

func TestXccovBuildDataObjectFormatRejects(t *testing.T) {
	t.Run("missing ObjectReference", func(t *testing.T) {
		if _, err := buildDataObjectFormat(DataObjectFormat{MimeType: "application/xml"}); err == nil {
			t.Error("DataObjectFormat without ObjectReference should error")
		}
	})
	t.Run("missing MimeType", func(t *testing.T) {
		if _, err := buildDataObjectFormat(DataObjectFormat{ObjectReference: "#r1"}); err == nil {
			t.Error("DataObjectFormat without MimeType should error")
		}
	})
	t.Run("both present builds", func(t *testing.T) {
		// Guards both mutations: a fully-specified format must NOT error.
		if _, err := buildDataObjectFormat(DataObjectFormat{ObjectReference: "#r1", MimeType: "application/xml"}); err != nil {
			t.Errorf("well-formed DataObjectFormat errored: %v", err)
		}
	})
}

// ---- buildCommitmentTypeIndication (xades_properties.go) ----

func TestXccovBuildCommitmentTypeIndicationRejects(t *testing.T) {
	t.Run("missing Identifier", func(t *testing.T) {
		if _, err := buildCommitmentTypeIndication(CommitmentType{ObjectReferences: []string{"#r1"}}); err == nil {
			t.Error("CommitmentTypeIndication without Identifier should error")
		}
	})
	t.Run("identifier present builds", func(t *testing.T) {
		// Guards the mutation: a commitment WITH an identifier must NOT error.
		if _, err := buildCommitmentTypeIndication(CommitmentType{Identifier: "urn:c"}); err != nil {
			t.Errorf("CommitmentTypeIndication with an identifier errored: %v", err)
		}
	})
}

// ---- essIssuerSerialDER (xades.go) ----

func TestXccovEssIssuerSerialDERNilSerial(t *testing.T) {
	// The reachable error branch is the second asn1.Marshal: a nil *big.Int serial fails to
	// encode ("empty integer"). essIssuerSerialDER reads only RawIssuer and SerialNumber, so a
	// bare certificate with a valid (empty RDNSequence) issuer and a nil serial isolates it.
	emptyName, err := asn1.Marshal([]asn1.RawValue{}) // SEQUENCE {} — a valid empty Name
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{RawIssuer: emptyName, SerialNumber: nil}
	if _, err := essIssuerSerialDER(cert); err == nil {
		t.Error("essIssuerSerialDER with a nil serial number should error")
	}

	// Guards the mutation: the SAME issuer with a valid serial must succeed (so the failure
	// above is attributable to the serial, not a malformed issuer).
	cert.SerialNumber = big.NewInt(5)
	if _, err := essIssuerSerialDER(cert); err != nil {
		t.Errorf("essIssuerSerialDER with a valid serial errored: %v", err)
	}
}
