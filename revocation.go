package xmldsig

import (
	"bytes"
	"crypto/x509"
	"time"

	"golang.org/x/crypto/ocsp"
)

// revStatus is a certificate's revocation status, derived only from authenticated revocation data.
type revStatus int

const (
	revNoData  revStatus = iota // no verified revocation data covers the certificate
	revStale                    // a good status, but the data is not fresh (§5.2.5)
	revGood                     // a fresh good status
	revOnHold                   // certificateHold — suspended (→ TRY_LATER)
	revRevoked                  // definitively revoked
)

// crlReasonCertificateHold is the RFC 5280 CRLReason value for a suspended certificate.
const crlReasonCertificateHold = 6

// certRevocationStatus determines cert's revocation status (EN 319 102-1 §5.2.6 step 4) from the
// CRLs and OCSP responses. Only data whose signature verifies against the (chain-validated) issuer
// is used — embedded RevocationValues are an attacker-controllable XAdES property, so a forged
// "revoked" CRL (denial of a valid signature) or forged "good" CRL (masking a real revocation) is
// ignored (INV-REVOCATION-AUTHENTIC). When several instances cover the certificate, the latest
// issued one wins (§5.2.6 NOTE 4) so a fresh pre-revocation instance cannot override a newer
// revocation.
func certRevocationStatus(cert, issuer *x509.Certificate, crls []*x509.RevocationList, ocsps []*ocsp.Response, validationTime time.Time) revStatus {
	var latest time.Time
	status := revNoData
	use := func(thisUpdate time.Time, st revStatus) {
		if status == revNoData || thisUpdate.After(latest) {
			latest, status = thisUpdate, st
		}
	}

	for _, crl := range crls {
		if !bytes.Equal(crl.RawIssuer, cert.RawIssuer) {
			continue
		}
		if crl.CheckSignatureFrom(issuer) != nil {
			continue // unauthenticated CRL — ignore
		}
		st := revGood
		for _, e := range crl.RevokedCertificateEntries {
			// A revocation effective AFTER the validation time does not apply at that time (the cert
			// was not yet revoked when the signature is being judged to have existed) — §5.5.4 step 4.
			if e.SerialNumber.Cmp(cert.SerialNumber) == 0 && !e.RevocationTime.After(validationTime) {
				st = revRevoked
				if e.ReasonCode == crlReasonCertificateHold {
					st = revOnHold
				}
				break
			}
		}
		if st == revGood && !isFresh(crl.ThisUpdate, crl.NextUpdate, validationTime) {
			st = revStale
		}
		use(crl.ThisUpdate, st)
	}

	for _, resp := range ocsps {
		if len(resp.Raw) == 0 {
			continue
		}
		// Re-parse to verify the signature against the issuer (the originally-parsed response may
		// have been parsed without an issuer and is therefore unauthenticated).
		v, err := ocsp.ParseResponse(resp.Raw, issuer)
		if err != nil {
			continue // unauthenticated / not issued under this issuer
		}
		// A delegated responder (an embedded certificate other than the issuer itself) must carry
		// id-kp-OCSPSigning — ParseResponse only checks it was issued by the CA, not that the CA
		// authorized it to sign OCSP (RFC 6960 §4.2.2.2). Otherwise any end-entity certificate the
		// CA issued could sign a forged response.
		if v.Certificate != nil && !v.Certificate.Equal(issuer) && !hasOCSPSigningEKU(v.Certificate) {
			continue
		}
		if v.SerialNumber == nil || v.SerialNumber.Cmp(cert.SerialNumber) != 0 {
			continue
		}
		var st revStatus
		switch {
		case v.Status == ocsp.Revoked && !v.RevokedAt.After(validationTime):
			st = revRevoked
			if v.RevocationReason == ocsp.CertificateHold {
				st = revOnHold
			}
		case v.Status == ocsp.Revoked || v.Status == ocsp.Good:
			// Good, or revoked only AFTER the validation time ⇒ not revoked at that time.
			st = revGood
			if !isFresh(v.ThisUpdate, v.NextUpdate, validationTime) {
				st = revStale
			}
		default: // ocsp.Unknown
			continue
		}
		use(v.ThisUpdate, st)
	}
	return status
}

// hasOCSPSigningEKU reports whether cert is authorized to sign OCSP responses (RFC 6960 §4.2.2.2).
func hasOCSPSigningEKU(cert *x509.Certificate) bool {
	for _, eku := range cert.ExtKeyUsage {
		if eku == x509.ExtKeyUsageOCSPSigning {
			return true
		}
	}
	return false
}

// isFresh implements the §5.2.5 Revocation Freshness Checker with the default maximum freshness.
// Step 1: with no configured maximum, the default maximum freshness is the thisUpdate..nextUpdate
// interval; without a nextUpdate the freshness cannot be determined (→ not fresh). Step 2: the data
// is fresh iff its issuance time (thisUpdate) is after validationTime − maxFreshness.
//
// The §5.2.5 predicate has NO lower bound on validationTime: with the default maximum freshness it
// reduces to validationTime < nextUpdate. That matters for the §5.5 process, which re-checks
// freshness at best-signature-time (§5.5.4 step 6): revocation data collected AFTER signing (the
// normal B-LT case, thisUpdate later than best-signature-time) is still fresh with respect to
// best-signature-time, and must not be rejected as "not yet issued".
func isFresh(thisUpdate, nextUpdate, validationTime time.Time) bool {
	if nextUpdate.IsZero() {
		return false
	}
	maxFreshness := nextUpdate.Sub(thisUpdate)
	return thisUpdate.After(validationTime.Add(-maxFreshness))
}

// checkChainRevocation runs the §5.2.6 step-4 revocation check over the validated chain (leaf to
// root), using the embedded RevocationValues plus any verifier-supplied data. It returns the
// EN 319 102-1 sub-indication for the first problem found, or NoSubIndication when every checked
// certificate is acceptable. The trust anchor (the chain's last certificate) is not checked.
//
// A definitive revocation always fails (regardless of RequireRevocation). Absent or stale data
// fails only when RequireRevocation is set, so a signature without embedded revocation data is not
// downgraded by default.
func (v *Verifier) checkChainRevocation(res *XAdESResult, validationTime time.Time) SubIndication {
	if len(res.Chains) == 0 {
		return NoSubIndication
	}
	chain := res.Chains[0]
	crls := append(append([]*x509.RevocationList(nil), res.EmbeddedCRLs...), v.CRLs...)
	ocsps := append(append([]*ocsp.Response(nil), res.EmbeddedOCSPs...), v.OCSPResponses...)
	// Candidate certificates for authenticating an indirect CRL's issuer: the chain plus the embedded
	// CertificateValues and the KeyInfo certificates.
	candidates := append([]*x509.Certificate(nil), chain...)
	candidates = append(candidates, res.EmbeddedCertificates...)
	if res.Signature != nil {
		candidates = append(candidates, keyInfoCertificates(res.Signature.KeyInfo)...)
	}
	for i := 0; i < len(chain)-1; i++ { // chain[len-1] is the trust anchor — not revocation-checked
		// Indirect CRLs (RFC 5280 §5.2.5/§5.3.3): an authenticated indirect CRL can ADD a revocation
		// (fail-safe — it never masks one), so it is checked alongside the direct status.
		if revoked, _, _ := v.indirectRevocation(chain[i], crls, candidates, validationTime); revoked {
			if i == 0 {
				return RevokedNoPOE
			}
			return RevokedCANoPOE
		}
		switch certRevocationStatus(chain[i], chain[i+1], crls, ocsps, validationTime) {
		case revRevoked:
			if i == 0 {
				return RevokedNoPOE
			}
			return RevokedCANoPOE
		case revOnHold:
			return TryLater
		case revStale, revNoData:
			if v.RequireRevocation {
				return TryLater
			}
		}
	}
	return NoSubIndication
}
