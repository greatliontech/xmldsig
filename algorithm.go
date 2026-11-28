// Package xmldsig creates and verifies XML Digital Signatures (W3C XML Signature
// Syntax and Processing 1.1) and XAdES advanced electronic signatures
// (ETSI EN 319 132-1, the current eIDAS-referenced XAdES standard).
//
// The API speaks opaque Document / Element handles (obtained from Parse); the library uses
// beevik/etree internally but does not expose it, so consumers need not depend on it. etree appears
// in the public surface only on the interop seam — FromEtree / FromEtreeElement to wrap, and
// (*Document).Etree() / (*Element).Etree() to unwrap — for callers that build or inspect the tree
// with etree directly.
//
// Two verification surfaces share one trust core, distinguished by a naming convention:
//
//   - The Verify* methods (Verify, VerifyDocument, VerifyXAdES, …) return a result value and an
//     error: a Go-error contract — the signature is valid, or it is not and the error explains why.
//   - Validate returns a *ValidationReport: the EN 319 102-1 three-valued status model
//     (PASSED / FAILED / INDETERMINATE with a sub-indication), where an unresolved "try later"
//     outcome is a first-class result rather than an error. Its ValidationProcess argument
//     selects the §5.3 / §5.5 / §5.6 process.
//
// The authoritative requirements contract lives in docs/specs.
package xmldsig

// AlgorithmID is a URI identifying a canonicalization, digest, signature, MAC, or
// transform algorithm, exactly as it appears in the Algorithm attribute of a
// ds:Signature. Algorithm identifiers are compared as opaque strings; the registries
// in this package map the recognized ones onto their cryptographic implementations.
type AlgorithmID string

// Canonicalization method identifiers (Canonical XML 1.0 §1.1). The trailing
// '#' in AlgExcC14N is part of the URI.
const (
	AlgC14N10              AlgorithmID = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
	AlgC14N10WithComments  AlgorithmID = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"
	AlgC14N11              AlgorithmID = "http://www.w3.org/2006/12/xml-c14n11"
	AlgC14N11WithComments  AlgorithmID = "http://www.w3.org/2006/12/xml-c14n11#WithComments"
	AlgExcC14N             AlgorithmID = "http://www.w3.org/2001/10/xml-exc-c14n#"
	AlgExcC14NWithComments AlgorithmID = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
)

// Transform identifiers (xmldsig-core1 §6.6) that are not also
// canonicalization methods.
const (
	AlgEnvelopedSignature AlgorithmID = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
	AlgBase64             AlgorithmID = "http://www.w3.org/2000/09/xmldsig#base64"
	AlgXPath              AlgorithmID = "http://www.w3.org/TR/1999/REC-xpath-19991116"
	AlgXPathFilter2       AlgorithmID = "http://www.w3.org/2002/06/xmldsig-filter2"
	AlgXSLT               AlgorithmID = "http://www.w3.org/TR/1999/REC-xslt-19991116"
)

// Digest (message-digest) algorithm identifiers (xmldsig-core1 §6).
// SHA-256/512 use the xmlenc namespace; SHA-224/384 use xmldsig-more.
const (
	AlgSHA1   AlgorithmID = "http://www.w3.org/2000/09/xmldsig#sha1"
	AlgSHA224 AlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#sha224"
	AlgSHA256 AlgorithmID = "http://www.w3.org/2001/04/xmlenc#sha256"
	AlgSHA384 AlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#sha384"
	AlgSHA512 AlgorithmID = "http://www.w3.org/2001/04/xmlenc#sha512"
)

// RSA PKCS#1 v1.5 signature method identifiers.
const (
	AlgRSASHA1   AlgorithmID = "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
	AlgRSASHA224 AlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha224"
	AlgRSASHA256 AlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	AlgRSASHA384 AlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"
	AlgRSASHA512 AlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
)

// RSASSA-PSS signature method identifiers (RFC 6931). MGF1 uses the same hash as the
// message digest; salt length equals the digest length.
const (
	AlgRSAPSSSHA1   AlgorithmID = "http://www.w3.org/2007/05/xmldsig-more#sha1-rsa-MGF1"
	AlgRSAPSSSHA224 AlgorithmID = "http://www.w3.org/2007/05/xmldsig-more#sha224-rsa-MGF1"
	AlgRSAPSSSHA256 AlgorithmID = "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1"
	AlgRSAPSSSHA384 AlgorithmID = "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1"
	AlgRSAPSSSHA512 AlgorithmID = "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1"
)

// ECDSA signature method identifiers. SignatureValue is the fixed-width big-endian
// r‖s concatenation (IEEE P1363), never ASN.1 DER (INV-ECDSA-P1363).
const (
	AlgECDSASHA1   AlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1"
	AlgECDSASHA224 AlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha224"
	AlgECDSASHA256 AlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
	AlgECDSASHA384 AlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"
	AlgECDSASHA512 AlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512"
)

// EdDSA signature method identifiers (RFC 9231). Ed25519 is fully supported; AlgEd448 is
// recognized for completeness but unserviced (the Go standard library has no Ed448) and
// the registries return an "unsupported method" error for it.
const (
	AlgEd25519 AlgorithmID = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519"
	AlgEd448   AlgorithmID = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448"
)

// DSA signature method identifiers. Verify-only and obsolete (xmldsig-core1 §6).
const (
	AlgDSASHA1   AlgorithmID = "http://www.w3.org/2000/09/xmldsig#dsa-sha1"
	AlgDSASHA256 AlgorithmID = "http://www.w3.org/2009/xmldsig11#dsa-sha256"
)

// HMAC (keyed-MAC) signature method identifiers. An HMAC result authenticates the
// message under a shared key; it never establishes signer identity (docs/specs/security.md §4).
const (
	AlgHMACSHA1   AlgorithmID = "http://www.w3.org/2000/09/xmldsig#hmac-sha1"
	AlgHMACSHA224 AlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha224"
	AlgHMACSHA256 AlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"
	AlgHMACSHA384 AlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha384"
	AlgHMACSHA512 AlgorithmID = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha512"
)
