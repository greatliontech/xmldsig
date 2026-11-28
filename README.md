# xmldsig

A Go library for W3C XML Signature 1.1 and ETSI XAdES. It signs and verifies XML documents, and it
runs the ETSI EN 319 102-1 signature validation process for long-term and archival signatures. It is
built on [beevik/etree](https://github.com/beevik/etree).

## Features

- Core W3C XML Signature 1.1, signing and verification, for enveloped, enveloping, and detached
  signatures.
- ETSI XAdES baseline profiles B-B, B-T, B-LT, and B-LTA (EN 319 132-1), plus legacy BES/EPES/T/C/X/X-L/A.
- The ETSI EN 319 102-1 validation process with PASSED, FAILED, and INDETERMINATE indications and the
  associated sub-indications.
- Verified payload extraction (`Result.DataReferences()`, `ValidatedReference.PayloadBytes()`, and
  `ValidatedReference.DigestInput`) without importing `beevik/etree`.
- RFC 3161 timestamps through a pluggable TSA client, including an HTTP client.
- Revocation checking with CRLs and OCSP, including indirect CRLs.
- Counter-signatures and signed manifests.
- A strict security posture by default. DTDs and duplicate XML attributes are rejected, unsupported
  transforms fail closed, and parsing is bounded.

## Install

```
go get github.com/greatliontech/xmldsig
```

The library requires a recent Go toolchain. See `go.mod` for the exact version.

## Sign

Create a `Signer` with a private key and a certificate, then produce an enveloped signature over the
document root.

```go
package main

import (
	"crypto/rsa"
	"crypto/x509"
	"os"

	"github.com/greatliontech/xmldsig"
)

func main() {
	doc, err := xmldsig.ParseString(`<doc><content>hello</content></doc>`)
	if err != nil {
		panic(err)
	}

	var key *rsa.PrivateKey     // load your RSA, ECDSA, or Ed25519 private key
	var cert *x509.Certificate  // load the matching leaf certificate

	signer := &xmldsig.Signer{
		Key:   key,
		Certs: []*x509.Certificate{cert},
	}
	_, err = signer.SignEnveloped(doc, doc.Root())
	if err != nil {
		panic(err)
	}

	out, err := doc.Bytes()
	if err != nil {
		panic(err)
	}
	os.Stdout.Write(out)
}
```

`Parse`, the `Sign*`/`Verify*`/`Validate`/`Extend*` entry points, and the verified
`ValidatedReference.Element` all use the opaque `xmldsig.Document` / `xmldsig.Element` types, so you
never have to import `beevik/etree`. If you already hold an `*etree.Document` (or need the
underlying tree), convert at the interop seam: `xmldsig.FromEtree(etreeDoc)` to wrap, and
`doc.Etree()` / `element.Etree()` to unwrap.

The `Signer` defaults to exclusive canonicalization and SHA-256 digests, and it derives the signature
method from the key type. `SignDetached` and `SignEnveloping` cover the other signature placements.

## Verify and extract the signed payload

Create a `Verifier` with the trust anchors. `VerifyDocument` finds the single signature in a document
and verifies it; use `Verify` or `VerifyXAdES` to verify a specific signature element.

Always unmarshal application data from `res.DataReferences()` rather than re-reading the raw XML
document (preventing XML signature-wrapping attacks):

```go
roots := x509.NewCertPool()
roots.AddCert(caCert)

verifier := &xmldsig.Verifier{Roots: roots}
res, err := verifier.VerifyDocument(doc)
if err != nil {
	return
}

// res.DataReferences() filters out SignedProperties, ds:KeyInfo (#Certificate1),
// CounterSignature, and ds:Manifest references, leaving only signed application payloads.
for _, ref := range res.DataReferences() {
	payload, err := ref.PayloadBytes() // derived strictly from verified DigestInput octets
	if err != nil {
		return
	}
	// xml.Unmarshal(payload, &invoice) ...
}
```

Verification enforces an algorithm allow-list, validates every reference digest, binds the key to a
trust anchor (handling unordered `[RootCA, IntermediateCA, Leaf]` `ds:X509Data` bags automatically),
and checks the signature over the canonicalized `SignedInfo`. The default policy accepts modern
algorithms only and requires at least a 2048-bit RSA modulus.

## XAdES

Set `Signer.XAdES` to produce a XAdES-BES or XAdES-EPES signature. The signed qualifying properties are
woven into the same `SignedInfo`.

```go
signer := &xmldsig.Signer{
	Key:   key,
	Certs: []*x509.Certificate{cert, issuer},
	XAdES: &xmldsig.XAdESProperties{SigningTime: time.Now()},
}
_, err := signer.SignEnveloped(doc, doc.Root())
```

`VerifyXAdES` performs core verification and the XAdES obligations. It confirms that the signed
properties are covered by the signature and that the signing certificate property binds the certificate
that actually verified.

## EN 319 102-1 validation (and B2B ingestion)

For a three-valued ETSI EN 319 102-1 status report rather than a Go error, use `Verifier.Validate`.
It returns a `ValidationReport` with `Passed`, `Failed`, or `Indeterminate` and the corresponding
sub-indication:

```go
verifier := &xmldsig.Verifier{Roots: roots, Policy: xmldsig.FacturaePolicy(true)}
report := verifier.Validate(doc, sig, xmldsig.ProcessBasic)
switch report.Indication {
case xmldsig.Passed:
	// Cryptographic, XAdES structural, and X.509/revocation trust checks all passed.
case xmldsig.Failed:
	// A cryptographic check failed, or the certificate was proven invalid at signing time.
case xmldsig.Indeterminate:
	// Trust chain or POE is indeterminate (e.g. NoCertificateChainFound or OutOfBoundsNoPOE).
	// Whenever cryptographic verification and XAdES structural/binding checks succeeded,
	// report.SigningCert and report.XAdES (including report.XAdES.DataReferences()) are populated.
}
```

`Validate` always runs full cryptographic verification (`SignedInfo` signature, all `ds:Reference`
digests, key strength, and algorithm policy) and XAdES structural/binding invariants even when X.509
chain building or TSA anchoring is `Indeterminate` (`NoCertificateChainFound` when `Roots == nil` or
an unknown CA signed the invoice, `OutOfBoundsNoPOE` on an expired historical certificate without a
timestamp, or missing `TSARoots`). Any tampered digest, bad signature, uncovered `SignedProperties`,
mismatched `SigningCertificate`, or mismatched timestamp imprint leaves `report.XAdES == nil`.

A single `Validate` entry point selects the standard process via a `ValidationProcess` argument:

- `ProcessBasic` runs the Basic Signature validation process (clause 5.3).
- `ProcessWithTime` runs the Validation with Time process (clause 5.5), recovering an expired or
  revoked status through the best signature time established by trusted timestamps.
- `ProcessArchival` runs the Validation with Archival Data process (clause 5.6), using the proof
  of existence chain from archive timestamps.

Set `Verifier.TSARoots` to anchor timestamp certificates, `Verifier.CRLs` and `Verifier.OCSPResponses`
to supply revocation data, and `Verifier.RequireBaseline` to require a specific baseline level.

## Long-term and archival levels

A per-level `Extend*` function adds the unsigned XAdES properties that move a signature up the
baseline ladder: `ExtendT`, `ExtendC`, `ExtendX`, `ExtendLT`, and `ExtendLTA`. Each takes its
required input (a TSA client, certificate/revocation references, or validation-data values) as a
parameter and a level-specific options struct for the rest.

```go
tsa := xmldsig.NewHTTPTSAClient("https://tsa.example.com")
err := xmldsig.ExtendT(doc, sig, tsa, xmldsig.ExtendTOptions{})
```

`ExtendT` adds a signature timestamp. `ExtendLT` embeds the certificate and revocation values for
long-term availability, taking them as the `*ValidationData` parameter. `ExtendLTA` adds an archive
timestamp over the whole signature for long-term integrity; baseline-conformant B-LTA creation also
supplies the timestamps' validation material through `ExtendLTAOptions.TimeStampValidationData`.

## Supported algorithms

- Signature. RSA with PKCS1v15, RSA-PSS, ECDSA, and Ed25519. DSA and HMAC are supported for
  verification.
- Digest. SHA-1, SHA-256, SHA-384, and SHA-512. SHA-1 is outside the default policy.
- Canonicalization. Canonical XML 1.0 and 1.1, and Exclusive XML Canonicalization, each with and
  without comments.
- Transforms. Enveloped signature, canonicalization, and base64. The XPath and XPath Filter 2.0
  filters run only their enveloped-equivalent idioms — `not(ancestor-or-self::ds:Signature)` (plus
  the namespace-agnostic `local-name()='Signature' and namespace-uri()='http://www.w3.org/2000/09/xmldsig#'`
  form) and `subtract /descendant::ds:Signature` — and only when the policy opts in by allowing that
  transform; general XPath, general XPath Filter 2.0, and XSLT are refused rather than skipped.

## Spanish e-invoicing (Facturae) and eIDAS

`FacturaePolicy(allowLegacySHA1)` returns a verification policy tuned for Spanish Facturae `.xsig`
invoices:

- Enables the AutoFirma `AlgXPath` (`not(ancestor-or-self::ds:Signature)`) and EU DSS
  `AlgXPathFilter2` (`subtract /descendant::ds:Signature`) signature-exclusion transforms.
- Enables `AllowLegacyXAdES` to accept legacy `http://uri.etsi.org/01903/v1.2.2#` XAdES elements and
  versioned `.../v1.2.2#SignedProperties` / `.../v1.3.2#SignedProperties` / `.../v1.4.1#SignedProperties`
  `Reference/@Type` URIs emitted by Spanish Facturae signers.
- When `allowLegacySHA1` is `true`, additionally enables `AlgSHA1`, `AlgRSASHA1`, 1024-bit RSA keys
  (legacy FNMT/DNIe certificates), and `AllowKeyInfoReferenceBinding` (accepting TS 101 903 §4.4.1
  BES/EPES signatures that bind the signing certificate via a signed `ds:Reference` to `ds:KeyInfo`,
  such as `URI="#Certificate1"`).

For strict modern eIDAS baseline verification without legacy XAdES or SHA-1 allowances, `EIDASPolicy()`
adds `AlgXPath` and `AlgXPathFilter2` onto `DefaultPolicy()`:

```go
verifier := &xmldsig.Verifier{Roots: roots, Policy: xmldsig.EIDASPolicy()}
```

## Security

- A DOCTYPE or DTD is rejected by default (`ErrDirectiveNotAllowed`), removing the XML external entity
  and entity-expansion surface.
- Duplicate XML attributes and duplicate namespace declarations (`xmlns` / `xmlns:prefix` or colliding
  expanded `{namespaceURI, localName}`) are rejected (`ErrDuplicateAttribute`), eliminating parser
  differentials between signature verification and downstream XML unmarshaling.
- Structural XML-DSig and XAdES attributes match only unprefixed attributes unless a standard
  namespace (`xml:id`) applies; foreign-prefixed attributes are never honored as wildcards.
- An unsupported transform causes verification to fail rather than silently skip the transform.
- Parsing and verification enforce element depth and node-count bounds (`ErrTraversalLimit`).
- Verified references expose exact post-transform bytes (`PayloadBytes()` and `DigestInput` via
  `Result.DataReferences()`, with `Element == nil` on octet-producing or empty-output references),
  preventing signature-wrapping and live-DOM differential attacks.
- Revocation data is honored only when its signature verifies against the chain-validated issuer.

## Standards

This library targets the current editions of the relevant specifications.

- W3C XML Signature Syntax and Processing Version 1.1.
- ETSI EN 319 132-1 for XAdES (with ETSI TS 101 903 building-block compatibility).
- ETSI EN 319 102-1 for the signature validation process.
- RFC 3161 for timestamps, RFC 5280 for certificate paths and CRLs, and RFC 6960 for OCSP.

## Dependencies

- [beevik/etree](https://github.com/beevik/etree) for the XML tree.
- [digitorus/pkcs7](https://github.com/digitorus/pkcs7) and
  [digitorus/timestamp](https://github.com/digitorus/timestamp) for CMS and RFC 3161.
- [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto) for OCSP and additional primitives.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
