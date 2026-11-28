package xmldsig

// FacturaePolicy returns a verification Policy tuned for Spanish Facturae electronic invoices (.xsig).
//
// In addition to DefaultPolicy's SHA-2, RSA ≥ 2048, and Canonical XML allow-lists, FacturaePolicy
// enables the bounded enveloped-equivalent XPath transforms emitted by the official Spanish
// @firma / AutoFirma desktop and server stacks (AlgXPath: not(ancestor-or-self::ds:Signature)) and
// EU DSS (AlgXPathFilter2: subtract /descendant::ds:Signature), as well as legacy XAdES namespace
// and versioned SignedProperties Reference/@Type compatibility (AllowLegacyXAdES) seen across
// Spanish Facturae 3.2.x emitters.
//
// Facturae invoices produced before roughly 2018 may be signed with SHA-1 (rsa-sha1 and sha1
// digests, 1024-bit RSA keys) or omit xades:SigningCertificate in favor of signing ds:KeyInfo via a
// ds:Reference (TS 101 903 §4.4.1). Pass allowLegacySHA1=true to accept those: it enables SHA-1
// digests, RSA-SHA1 signatures, a 1024-bit RSA modulus floor, and AllowKeyInfoReferenceBinding.
// SHA-1 is cryptographically weak — enable it only when verifying historical invoices, and prefer
// pairing it with a historical Verifier.Now or EN 319 102-1 timestamp/archival validation.
func FacturaePolicy(allowLegacySHA1 bool) Policy {
	// DefaultPolicy allocates fresh maps on each call, so mutating them here is local to the result.
	p := DefaultPolicy()
	p.Transform[AlgXPath] = true
	p.Transform[AlgXPathFilter2] = true
	p.AllowLegacyXAdES = true
	if allowLegacySHA1 {
		p.Digest[AlgSHA1] = true
		p.Signature[AlgRSASHA1] = true
		p.MinRSABits = 1024
		p.AllowKeyInfoReferenceBinding = true
	}
	return p
}
