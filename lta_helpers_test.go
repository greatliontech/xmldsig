package xmldsig

import (
	"bytes"
	"crypto/x509"
	"testing"

	"github.com/beevik/etree"
)

func TestEncapsulatedObjectDER(t *testing.T) {
	// encapsulatedObjectDER extracts the cert/CRL/OCSP DER from a CertificateValues, RevocationValues or
	// TimeStampValidationData element (the objects a distributed ArchiveTimeStamp's Include can cover). The
	// extracted DER must key identically to the originals so a POE granted on it matches the object.
	ca, caKey := testCA(t)
	leaf, _ := testLeaf(t, ca, caKey)
	crlDER := testCRL(t, ca, caKey)
	ocspDER := testOCSP(t, ca, caKey, leaf.SerialNumber)

	contains := func(label string, got [][]byte, want ...[]byte) {
		t.Helper()
		for _, w := range want {
			found := false
			for _, g := range got {
				if bytes.Equal(g, w) {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("%s: an expected DER (%d bytes) was not extracted", label, len(w))
			}
		}
		if len(got) != len(want) {
			t.Errorf("%s: extracted %d DERs, want %d", label, len(got), len(want))
		}
	}

	cv := nsWrap(buildCertificateValues([]*x509.Certificate{ca, leaf}))
	contains("CertificateValues", encapsulatedObjectDER(cv), ca.Raw, leaf.Raw)

	rv, err := buildRevocationValues([][]byte{crlDER}, [][]byte{ocspDER})
	if err != nil {
		t.Fatal(err)
	}
	contains("RevocationValues", encapsulatedObjectDER(nsWrap(rv)), crlDER, ocspDER)

	tsvd, err := buildTimeStampValidationData(&ValidationData{
		Certificates:  []*x509.Certificate{ca},
		CRLs:          [][]byte{crlDER},
		OCSPResponses: [][]byte{ocspDER},
	})
	if err != nil {
		t.Fatal(err)
	}
	contains("TimeStampValidationData", encapsulatedObjectDER(nsWrap(tsvd)), ca.Raw, crlDER, ocspDER)

	// A non-values element contributes nothing.
	if got := encapsulatedObjectDER(etree.NewElement("xades:SignatureTimeStamp")); len(got) != 0 {
		t.Errorf("non-values element must yield no DER, got %d", len(got))
	}
}
