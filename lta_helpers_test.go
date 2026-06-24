package xmldsig

import (
	"bytes"
	"crypto/x509"
	"testing"
	"time"

	"github.com/beevik/etree"
	"golang.org/x/crypto/ocsp"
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

func TestSelectRevocationForSlidingRevokedAndOCSP(t *testing.T) {
	// Complements TestSelectRevocationForSliding (CRL POE/issuance guards) with the REVOKED CRL branch,
	// the wrong-issuer skip, and the whole OCSP path — every skip defends against using wrong or
	// unauthenticated revocation data in the §5.6.2.2 slide.
	ca, caKey := testCA(t)
	leaf, _ := testLeaf(t, ca, caKey)
	other, otherKey := testCA(t)
	control := time.Unix(tNow, 0)
	parse := func(der []byte) *x509.RevocationList {
		crl, err := x509.ParseRevocationList(der)
		if err != nil {
			t.Fatal(err)
		}
		return crl
	}
	revCRL := parse(revokingCRL(t, ca, caKey, time.Unix(crlThis, 0), time.Unix(revFuture, 0), leaf.SerialNumber))
	wrongIssuerCRL := parse(revokingCRL(t, other, otherKey, time.Unix(crlThis, 0), time.Unix(revFuture, 0), leaf.SerialNumber))

	poe := newPOESet()
	poe.add(revCRL.Raw, time.Unix(gAts, 0))
	poe.add(wrongIssuerCRL.Raw, time.Unix(gAts, 0))

	// A revoking CRL with a POE <= control → one REVOKED instance (the revoked branch + reason).
	if got := selectRevocationForSliding(leaf, ca, []*x509.RevocationList{revCRL}, nil, poe, control); len(got) != 1 || !got[0].revoked {
		t.Errorf("revoking CRL: want 1 revoked instance, got %d", len(got))
	}
	// A CRL whose issuer DN is not the certificate's issuer is skipped (and never signature-checked).
	if got := selectRevocationForSliding(leaf, ca, []*x509.RevocationList{wrongIssuerCRL}, nil, poe, control); len(got) != 0 {
		t.Errorf("wrong-issuer CRL must be skipped, got %d", len(got))
	}

	// OCSP: a good response (authentic against the issuer, ThisUpdate < control, with a POE) → one
	// non-revoked instance; an entry with no raw bytes is skipped (cannot be re-authenticated).
	ocspDER := testOCSP(t, ca, caKey, leaf.SerialNumber)
	r, err := ocsp.ParseResponse(ocspDER, ca)
	if err != nil {
		t.Fatal(err)
	}
	poe.add(ocspDER, time.Unix(gAts, 0))
	if got := selectRevocationForSliding(leaf, ca, nil, []*ocsp.Response{r}, poe, control); len(got) != 1 || got[0].revoked {
		t.Errorf("good OCSP: want 1 non-revoked instance, got %d", len(got))
	}
	if got := selectRevocationForSliding(leaf, ca, nil, []*ocsp.Response{{}}, poe, control); len(got) != 0 {
		t.Errorf("OCSP with empty Raw must be skipped, got %d", len(got))
	}
}
