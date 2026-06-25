package xmldsig

// EIDASPolicy returns a verification Policy for eIDAS-conformant XAdES signatures (ETSI EN 319 132-1
// baseline). It is the strict DefaultPolicy — modern algorithms only, RSA ≥ 2048, SHA-2 digests —
// plus the two enveloped-equivalent XPath idioms the EU signing stacks emit on the document
// reference:
//
//   - XPath Filter 2.0 subtract /descendant::ds:Signature — the EU DSS reference library's default
//     for enveloped XAdES (Policy.Transform[AlgXPathFilter2]);
//   - plain XPath not(ancestor-or-self::ds:Signature) — the Spanish @firma / AutoFirma form
//     (Policy.Transform[AlgXPath]).
//
// Only those bounded idioms run (both reduce to "exclude every ds:Signature subtree"); any other
// XPath / XPath Filter 2.0 expression still fails closed, as does XSLT. Everything else matches
// DefaultPolicy, so a signature that does NOT use an XPath transform verifies identically under both.
//
// This is verification policy only. To also enforce structural baseline conformance, set
// Verifier.RequireBaseline (e.g. &BaselineBLTA value); supply Verifier.TSARoots for B-T/B-LT/B-LTA
// timestamps and Verifier.CRLs / Verifier.OCSPResponses (or the signature's embedded
// RevocationValues) for B-LT/B-LTA revocation material.
func EIDASPolicy() Policy {
	// DefaultPolicy allocates fresh maps on each call, so mutating Transform here is local.
	p := DefaultPolicy()
	p.Transform[AlgXPath] = true
	p.Transform[AlgXPathFilter2] = true
	return p
}
