package xmldsig

// FacturaePolicy returns a verification Policy tuned for Spanish Facturae electronic invoices.
//
// Real Facturae signatures — confirmed against the official AutoFirma / @firma output, the
// Facturae-PHP library, and a real signed .xsig invoice — are XAdES-EPES, enveloped, with a single
// document ds:Reference (URI="") carrying only the enveloped-signature transform, a SignedInfo
// canonicalized with Canonical XML 1.0, and the legacy V1 xades:SigningCertificate. The default
// verifier already handles that shape: Canonical XML 1.0 is on the DefaultPolicy allow-list, and the
// SigningCertificate(V2→V1) binding falls back to the V1 form (checkSigningCertificateBinding). So
// modern Facturae (SHA-256/512) verifies under DefaultPolicy unchanged, and FacturaePolicy(false) is
// just DefaultPolicy.
//
// Facturae invoices produced before roughly 2018 are signed entirely with SHA-1 (rsa-sha1 and sha1
// digests, ~1024-bit RSA keys). Pass allowLegacySHA1=true to accept those: it enables the SHA-1
// digest and RSA-SHA1 signature methods (verify-only) and lowers the RSA modulus floor to 1024 bits.
// SHA-1 is cryptographically weak — enable it only to verify genuinely old invoices, and prefer
// pairing it with a historical Verifier.Now inside the signing certificate's validity window.
func FacturaePolicy(allowLegacySHA1 bool) Policy {
	// DefaultPolicy allocates fresh maps on each call, so mutating them here is local to the result.
	p := DefaultPolicy()
	if allowLegacySHA1 {
		p.Digest[AlgSHA1] = true
		p.Signature[AlgRSASHA1] = true
		p.MinRSABits = 1024
	}
	return p
}
