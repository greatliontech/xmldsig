package xmldsig

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// Indirect-CRL support (RFC 5280 §5.2.5 IssuingDistributionPoint, §5.3.3 certificateIssuer entry
// extension). The direct-CRL matching in revocation.go keys a CRL to a certificate by issuer-DN
// equality and authenticates it against the certificate's own chain issuer. An indirect CRL is signed
// by a dedicated CRL issuer (possibly a different DN) and names each entry's certificate issuer with
// the per-entry certificateIssuer extension. This module recognizes such CRLs and extracts the
// revocations they record.
//
// SAFETY (fail-safe / no false-PASS): indirect CRLs are consulted ONLY to ADD a revocation (a FAIL),
// never to assert a good/fresh status. So an indirect CRL can turn an otherwise-acceptable signature
// INDETERMINATE/FAILED, but can never MASK a revocation recorded elsewhere — the dangerous direction.
//
// CRL-issuer authorization is DELIBERATELY the loose "the CRL issuer chains to a trusted root and is
// permitted to sign CRLs (cRLSign)", not the stricter RFC 5280 §6.3.3 binding (the certificate's
// CRLDistributionPoints.cRLIssuer must NAME the CRL issuer). The strict binding — and IDP
// distributionPoint / onlySomeReasons scoping — would honor FEWER indirect CRLs, so a real revocation
// recorded by an issuer the certificate does not name (a misconfiguration, or a revocation the relying
// party legitimately holds) would be MISSED — a false-PASS direction. The loose model honors MORE
// revocations (the no-false-PASS-safe direction); its only downside is that a trusted-but-wrong cRLSign
// issuer could over-revoke, which is a denial, never a bypass. The strict binding is therefore an opt-in
// precision/DoS-resistance tightening, not a default; it is not implemented.

var (
	oidExtIssuingDistributionPoint = asn1.ObjectIdentifier{2, 5, 29, 28}
	oidExtCertificateIssuer        = asn1.ObjectIdentifier{2, 5, 29, 29}
)

// idpInfo is the subset of the RFC 5280 §5.2.5 IssuingDistributionPoint this library interprets.
type idpInfo struct {
	indirectCRL   bool
	onlyUserCerts bool
	onlyCACerts   bool
}

// parseIDP parses an IssuingDistributionPoint extension value (RFC 5280 §5.2.5):
//
//	IssuingDistributionPoint ::= SEQUENCE {
//	    distributionPoint          [0] DistributionPointName OPTIONAL,
//	    onlyContainsUserCerts      [1] BOOLEAN DEFAULT FALSE,
//	    onlyContainsCACerts        [2] BOOLEAN DEFAULT FALSE,
//	    onlySomeReasons            [3] ReasonFlags OPTIONAL,
//	    indirectCRL                [4] BOOLEAN DEFAULT FALSE,
//	    onlyContainsAttributeCerts [5] BOOLEAN DEFAULT FALSE }
//
// It interprets indirectCRL, onlyContainsUserCerts and onlyContainsCACerts; distributionPoint,
// onlySomeReasons and onlyContainsAttributeCerts are skipped (their scoping is not yet honored — see the
// module SAFETY note: ignoring scope can only widen which certificates a revocation applies to).
func parseIDP(der []byte) (idpInfo, error) {
	var info idpInfo
	input := cryptobyte.String(der)
	var seq cryptobyte.String
	if !input.ReadASN1(&seq, cryptobyte_asn1.SEQUENCE) || !input.Empty() {
		return info, errors.New("xmldsig: malformed IssuingDistributionPoint")
	}
	// Walk the context-specific fields by tag NUMBER. The boolean fields are read by their content byte,
	// accepting both the primitive (DER-mandated) and the constructed encoding: silently misreading an
	// indirect CRL as direct would DROP its revocations (the dangerous direction), so recognition is
	// deliberately encoding-tolerant. distributionPoint [0] and onlySomeReasons [3] are skipped.
	for !seq.Empty() {
		var field cryptobyte.String
		var tag cryptobyte_asn1.Tag
		if !seq.ReadAnyASN1(&field, &tag) {
			return info, errors.New("xmldsig: malformed IDP field")
		}
		if tag&0xc0 != 0x80 {
			continue // not context-specific — outside the IDP grammar; ignore
		}
		switch tag & 0x1f {
		case 1:
			info.onlyUserCerts = idpBool(field)
		case 2:
			info.onlyCACerts = idpBool(field)
		case 4:
			info.indirectCRL = idpBool(field)
		}
	}
	return info, nil
}

// idpBool interprets an IDP boolean field content (DER: a single byte, 0xFF = true, 0x00 = false).
func idpBool(field cryptobyte.String) bool {
	return len(field) == 1 && field[0] != 0
}

// parseCertificateIssuerDN extracts the directoryName from a certificateIssuer entry extension value
// (RFC 5280 §5.3.3: certificateIssuer ::= GeneralNames), returning the DER of the Name — directly
// comparable to x509.Certificate.RawIssuer/RawSubject. ok=false if no directoryName GeneralName present.
func parseCertificateIssuerDN(der []byte) ([]byte, bool) {
	input := cryptobyte.String(der)
	var seq cryptobyte.String
	if !input.ReadASN1(&seq, cryptobyte_asn1.SEQUENCE) {
		return nil, false
	}
	for !seq.Empty() {
		var gn cryptobyte.String
		var tag cryptobyte_asn1.Tag
		if !seq.ReadAnyASN1(&gn, &tag) {
			return nil, false
		}
		// directoryName [4] EXPLICIT Name — the contents are the Name (RDNSequence SEQUENCE) DER.
		if tag == cryptobyte_asn1.Tag(4).Constructed().ContextSpecific() {
			return append([]byte(nil), gn...), true
		}
	}
	return nil, false
}

// crlIDP returns the parsed IssuingDistributionPoint of crl, with ok=false when absent or malformed.
func crlIDP(crl *x509.RevocationList) (idpInfo, bool) {
	for _, ext := range crl.Extensions {
		if ext.Id.Equal(oidExtIssuingDistributionPoint) {
			info, err := parseIDP(ext.Value)
			if err != nil {
				return idpInfo{}, false
			}
			return info, true
		}
	}
	return idpInfo{}, false
}

// indirectCRLRevokes reports whether the indirect CRL revokes cert at validationTime. It carries the
// per-entry certificateIssuer forward (RFC 5280 §5.3.3: the first entry's issuer defaults to the CRL
// issuer; each certificateIssuer applies until the next), and matches cert.SerialNumber against an entry
// whose effective certificate-issuer DN equals cert.RawIssuer and whose revocation is effective at or
// before validationTime. The CRL must already be authenticated by the caller. Returns only revocations.
func indirectCRLRevokes(cert *x509.Certificate, crl *x509.RevocationList, validationTime time.Time) (bool, time.Time, int) {
	currentIssuer := crl.RawIssuer // §5.3.3 default for entries before the first certificateIssuer
	for _, e := range crl.RevokedCertificateEntries {
		for _, ext := range e.Extensions {
			if ext.Id.Equal(oidExtCertificateIssuer) {
				if dn, ok := parseCertificateIssuerDN(ext.Value); ok {
					currentIssuer = dn
				}
				break
			}
		}
		if e.SerialNumber.Cmp(cert.SerialNumber) == 0 &&
			bytes.Equal(currentIssuer, cert.RawIssuer) &&
			!e.RevocationTime.After(validationTime) {
			return true, e.RevocationTime, e.ReasonCode
		}
	}
	return false, time.Time{}, 0
}

// indirectRevocation reports whether any authenticated indirect CRL revokes cert at validationTime,
// returning the revocation time and reason. An indirect CRL is honored only when a candidate certificate
// is its CRL issuer (subject DN matches), verifies the CRL signature, chains to a configured trust root
// and is permitted to sign CRLs (cRLSign key usage). Fail-safe: only revocations are returned, so an
// indirect CRL can add a FAIL but never mask one (see the module SAFETY note). Returns false when no
// trust roots are configured (no CRL issuer can be authenticated).
func (v *Verifier) indirectRevocation(cert *x509.Certificate, crls []*x509.RevocationList, candidates []*x509.Certificate, validationTime time.Time) (bool, time.Time, int) {
	if v.Roots == nil {
		return false, time.Time{}, 0
	}
	for _, crl := range crls {
		idp, ok := crlIDP(crl)
		if !ok || !idp.indirectCRL {
			continue // not an indirect CRL — the direct path handles it
		}
		if idp.onlyCACerts && !cert.IsCA {
			continue
		}
		if idp.onlyUserCerts && cert.IsCA {
			continue
		}
		if v.authenticateCRLIssuer(crl, candidates, validationTime) == nil {
			continue
		}
		if revoked, revTime, reason := indirectCRLRevokes(cert, crl, validationTime); revoked {
			return true, revTime, reason
		}
	}
	return false, time.Time{}, 0
}

// indirectRevInstances returns sliding revocation instances (EN 319 102-1 §5.6.2.2) for cert drawn from
// authenticated indirect CRLs that are in scope and proven by the POE set to have existed at or before
// control-time. Only revoking instances are produced (fail-safe): an indirect CRL can drive control-time
// back to a revocation but can never assert a good/fresh status into the slide.
func (v *Verifier) indirectRevInstances(cert *x509.Certificate, crls []*x509.RevocationList, candidates []*x509.Certificate, poe *poeSet, control time.Time) []revInstance {
	if v.Roots == nil {
		return nil
	}
	var out []revInstance
	for _, crl := range crls {
		idp, ok := crlIDP(crl)
		if !ok || !idp.indirectCRL {
			continue
		}
		if (idp.onlyCACerts && !cert.IsCA) || (idp.onlyUserCerts && cert.IsCA) {
			continue
		}
		if !crl.ThisUpdate.Before(control) || !poe.hasPOEAtOrBefore(crl.Raw, control) {
			continue // §5.6.2.2 step 2a: issued before control-time and proven to exist by then
		}
		if v.authenticateCRLIssuer(crl, candidates, control) == nil {
			continue
		}
		if revoked, revTime, reason := indirectCRLRevokes(cert, crl, control); revoked {
			out = append(out, revInstance{
				issuance: crl.ThisUpdate, nextUpdate: crl.NextUpdate,
				revoked: true, revTime: revTime, revReason: reason, sigAlg: crl.SignatureAlgorithm,
			})
		}
	}
	return out
}

// authenticateCRLIssuer returns the candidate certificate that issued crl — its subject DN matches the
// CRL issuer, it verifies the CRL signature, it chains to a configured trust root at validationTime, and
// it is permitted to sign CRLs — or nil if none qualifies.
func (v *Verifier) authenticateCRLIssuer(crl *x509.RevocationList, candidates []*x509.Certificate, validationTime time.Time) *x509.Certificate {
	inter := x509.NewCertPool()
	if v.Intermediates != nil {
		inter = v.Intermediates.Clone()
	}
	for _, c := range candidates {
		inter.AddCert(c)
	}
	for _, c := range candidates {
		if !bytes.Equal(c.RawSubject, crl.RawIssuer) {
			continue
		}
		if c.KeyUsage != 0 && c.KeyUsage&x509.KeyUsageCRLSign == 0 {
			continue // not permitted to sign CRLs
		}
		if crl.CheckSignatureFrom(c) != nil {
			continue // CRL not signed by this candidate
		}
		if _, err := c.Verify(x509.VerifyOptions{
			Roots:         v.Roots,
			Intermediates: inter,
			CurrentTime:   validationTime,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}); err == nil {
			return c
		}
	}
	return nil
}
