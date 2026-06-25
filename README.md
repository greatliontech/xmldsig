# xmldsig

A Go library for W3C XML Signature 1.1 and ETSI XAdES. It signs and verifies XML documents, and it
runs the ETSI EN 319 102-1 signature validation process for long-term and archival signatures. It is
built on [beevik/etree](https://github.com/beevik/etree).

## Features

- Core W3C XML Signature 1.1, signing and verification, for enveloped, enveloping, and detached
  signatures.
- ETSI XAdES baseline profiles B-B, B-T, B-LT, and B-LTA (EN 319 132-1).
- The ETSI EN 319 102-1 validation process with PASSED, FAILED, and INDETERMINATE indications and the
  associated sub-indications.
- RFC 3161 timestamps through a pluggable TSA client, including an HTTP client.
- Revocation checking with CRLs and OCSP, including indirect CRLs.
- Counter-signatures and signed manifests.
- A strict security posture by default. DTDs are rejected, unsupported transforms fail closed, and
  parsing is bounded.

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

## Verify

Create a `Verifier` with the trust anchors. `VerifyDocument` finds the single signature in a document
and verifies it. Use `Verify` to verify a specific signature element.

```go
roots := x509.NewCertPool()
roots.AddCert(caCert)

verifier := &xmldsig.Verifier{Roots: roots}
res, err := verifier.VerifyDocument(doc)
if err != nil {
	// the signature did not verify, or the chain did not validate
	return
}
// res.SigningCert is the leaf certificate that signed the document
_ = res.SigningCert
```

Verification enforces an algorithm allow-list, validates every reference digest, binds the key to a
trust anchor, and checks the signature over the canonicalized `SignedInfo`. All checks must pass. The
default policy accepts modern algorithms only and requires at least a 2048-bit RSA modulus.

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

## EN 319 102-1 validation

For a status-based result rather than a Go error, use the validation process. It returns a
`ValidationReport` with an indication and a sub-indication.

```go
verifier := &xmldsig.Verifier{Roots: roots}
report := verifier.Validate(doc, sig, xmldsig.ProcessBasic)
switch report.Indication {
case xmldsig.Passed:
	// the signature is valid and meets the policy
case xmldsig.Failed:
	// a cryptographic check failed, or the certificate was proven invalid at signing time
default:
	// indeterminate, see report.SubIndication and report.Detail
}
```

A single `Validate` entry point selects the standard process via a `ValidationProcess` argument.

- `ProcessBasic` runs the Basic Signature validation process (clause 5.3).
- `ProcessWithTime` runs the Validation with Time process (clause 5.5), recovering an expired or
  revoked status through the best signature time established by trusted timestamps.
- `ProcessArchival` runs the Validation with Archival Data process (clause 5.6), using the proof
  of existence chain from archive timestamps.

Each process starts from the previous one's result, so a higher process can *recover* the recoverable
indeterminate outcomes of a lower one — but it also applies the additional acceptance checks its
clause mandates (e.g. the time-stamp delay and timestamp coherence of clause 5.5), so a higher
process may report indeterminate where Basic passed.

Set `Verifier.TSARoots` to anchor timestamp certificates; timestamp-bearing signatures fail closed
when those roots are not configured. Set `Verifier.CRLs` and `Verifier.OCSPResponses` to supply
revocation data, and `Verifier.RequireBaseline` to require a specific baseline level.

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
  filters run only their enveloped-equivalent idioms — `not(ancestor-or-self::ds:Signature)` (the
  Spanish AutoFirma form) and `subtract /descendant::ds:Signature` (the EU DSS form) — and only when
  the policy opts in by allowing that transform; general XPath, general XPath Filter 2.0, and XSLT are
  not run and are refused rather than skipped.

## Spanish e-invoicing (Facturae)

`FacturaePolicy` returns a verification policy tuned for Spanish Facturae invoices. Modern Facturae
(SHA-256/512, Canonical XML 1.0, V1 `SigningCertificate`, enveloped) verifies under the strict default
policy; pass `FacturaePolicy(true)` to also accept legacy invoices signed with SHA-1.

eIDAS-conformant XAdES produced by national stacks wraps the enveloped removal in an XPath transform:
AutoFirma uses `not(ancestor-or-self::ds:Signature)` (allow `Policy.Transform[AlgXPath]`), and the EU
DSS reference library uses XPath Filter 2.0 `subtract /descendant::ds:Signature`
(allow `Policy.Transform[AlgXPathFilter2]`). `EIDASPolicy` bundles both opt-ins onto the strict
default, so eIDAS signatures verify without hand-assembling the policy:

```go
verifier := &xmldsig.Verifier{Roots: roots, Policy: xmldsig.EIDASPolicy()}
```

Pair it with `Verifier.RequireBaseline` for structural baseline conformance and `Verifier.TSARoots` /
`Verifier.CRLs` / `Verifier.OCSPResponses` for B-T/B-LT/B-LTA material.

## Security

- A DOCTYPE or DTD is rejected by default, which removes the XML external entity surface.
- An unsupported transform causes verification to fail rather than silently skip the transform.
- Parsing is bounded by depth and node count.
- A reference reports the exact element it digested, so an application acts on the node that was
  signed rather than re-resolving by name.
- Revocation data is honored only when its signature verifies against the chain-validated issuer.

## Standards

This library targets the current editions of the relevant specifications.

- W3C XML Signature Syntax and Processing Version 1.1.
- ETSI EN 319 132-1 for XAdES.
- ETSI EN 319 102-1 for the signature validation process.
- RFC 3161 for timestamps, RFC 5280 for certificate paths and CRLs, and RFC 6960 for OCSP.

## Dependencies

- [beevik/etree](https://github.com/beevik/etree) for the XML tree.
- [digitorus/pkcs7](https://github.com/digitorus/pkcs7) and
  [digitorus/timestamp](https://github.com/digitorus/timestamp) for CMS and RFC 3161.
- [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto) for OCSP and additional primitives.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
