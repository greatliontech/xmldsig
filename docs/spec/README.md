# xmldsig — Specification (authoritative)

This directory is the **requirements contract** for the `github.com/greatliontech/xmldsig`
library. Code conforms to this spec, not the reverse. It is derived from the canonical
standards listed below; where this document and the code disagree, this document wins and
the code is a bug.

## 1. Goal

A pure-Go library that **creates and verifies** XML Digital Signatures and XAdES advanced
electronic signatures, covering the full breadth selected by the project owner:

- **All three XML-DSig packaging types**: enveloped, enveloping, detached.
- **All three canonicalization families**, each with and without comments:
  Canonical XML 1.0, Canonical XML 1.1, Exclusive XML Canonicalization 1.0.
- **All XAdES levels**: BES, EPES, T, C, X (type 1 & 2), X-L, A.

## 2. Governing standards (canonical specs)

| Domain | Standard | Identifier used in this repo |
|---|---|---|
| Core signature | XML Signature Syntax and Processing 1.1 (W3C REC 2013-04-11) | `xmldsig-core1` |
| Canonical XML 1.0 | W3C REC 2001-03-15 | `c14n10` |
| Canonical XML 1.1 | W3C REC 2008-05-02 | `c14n11` |
| Exclusive C14N 1.0 | W3C REC 2002-07-18 | `exc-c14n` |
| XPath Filter 2.0 | W3C REC 2002-11-08 | `xpath-filter2` |
| Advanced signatures | ETSI TS 101 903 **v1.3.2** core + **v1.4.1** extensions | `xades` |
| RFC 3161 timestamp | IETF RFC 3161 + RFC 5816 (ESSCertIDv2) | `rfc3161` |
| OCSP | IETF RFC 6960 | `ocsp` |

### 2.1 XAdES version decision (normative)

The page the project owner linked (`https://www.w3.org/TR/XAdES/`) is the **2003 W3C Note**,
which is XAdES **v1.1.1** (namespace `http://uri.etsi.org/01903/v1.1.1#`). That version predates
the BES/EPES forms, the `*V2` properties, and the corrected `ArchiveTimeStamp` — none of which
can be expressed in it. The selected scope (BES/EPES … A, with V2 forms) is only realizable in
**ETSI TS 101 903 v1.3.2** (`http://uri.etsi.org/01903/v1.3.2#`) with the **v1.4.1** additions
(`http://uri.etsi.org/01903/v1.4.1#`). This library therefore targets **v1.3.2 + v1.4.1**. The
2003 Note is out of scope.

## 3. Dependency policy

Per the project convention "prefer stdlib / `golang.org/x/...`; ask before adding third-party":

| Need | Source | Status |
|---|---|---|
| XML tree (prefix-preserving) | `github.com/beevik/etree` | **approved** by owner |
| Sign/verify (RSA, ECDSA, Ed25519, DSA-verify) | `crypto/*` stdlib | stdlib |
| Cert / CRL parsing, `IssuerSerial` | `crypto/x509`, `crypto/x509/pkix` | stdlib |
| OCSP request/response | `golang.org/x/crypto/ocsp` | x/ (Go-team) |
| RFC 3161 timestamp request/parse (XAdES-T+) | `github.com/digitorus/timestamp` | **approved + pinned**; wired at chunk 12 |
| PKCS7 / CMS (timestamp & OCSP tokens) | `github.com/digitorus/pkcs7` | **approved + pinned**; wired at chunk 12 |

The canonicalization engine is **hand-written** on top of etree. etree's `WriteSettings`
"canonical" flags are *not* C14N and must not be used for canonical output.

## 4. Specification map

- [`canonicalization.md`](canonicalization.md) — the three C14N families, exact rules.
- [`core-signature.md`](core-signature.md) — `ds:Signature` model, generation/validation,
  reference processing, transforms, algorithms, KeyInfo.
- [`xades.md`](xades.md) — qualifying properties, level definitions, timestamp & revocation data.
- [`security.md`](security.md) — verifier obligations and threat model (signature wrapping,
  algorithm downgrade, transform abuse).

## 5. Public API shape (informative, refined per chunk)

```
package xmldsig

// Canonicalization
type Canonicalizer interface {
    Canonicalize(nodes ...*etree.Element) ([]byte, error)
    Algorithm() AlgorithmID
}

// Signing
type Signer struct { /* key, cert chain, c14n, digest+sig algs, packaging, xades opts */ }
func (s *Signer) Sign(doc *etree.Document, opts ...Option) error

// Verifying
type Verifier struct { /* trust roots, allowed algorithms, time source, revocation policy */ }
func (v *Verifier) Verify(doc *etree.Document) (*Result, error)
```

The concrete API is settled chunk by chunk; this block only fixes the top-level entry points.

## 6. Project invariants (spec-tier until code can violate them)

These are recorded here at design stage; each is promoted to an enforced test/type when the
chunk that can first violate it lands (per Issue triage gate 1). `INV-*` ids are referenced
from the relevant spec section and from the plan.

- **INV-C14N-DETERMINISM** — For a fixed input node-set and algorithm, canonical output is a
  byte-for-byte deterministic function of the input. *Violation:* two runs (or a re-serialize
  round-trip) produce differing octets ⇒ signatures randomly fail. *Lands:* chunk 2.
- **INV-C14N-NS-MINIMAL (exclusive)** — Exclusive C14N emits a namespace declaration iff the
  prefix is visibly utilized by the node (or is in `PrefixList`) and not already output with the
  same value by the nearest output ancestor that utilizes it. *Violation:* moving a signed
  subtree into a new XML context changes its canonical form ⇒ valid signature breaks (the exact
  property exclusive c14n exists to guarantee). *Lands:* chunk 4.
- **INV-DIGEST-OVER-TRANSFORMED** — The digest in a `Reference` is computed over the *output of
  the full transform chain*, in order, never over the raw referent. *Violation:* signer/verifier
  digest different octets ⇒ false reject or, worse, a transform that strips content is ignored.
  *Lands:* chunk 6.
- **INV-SIGNEDINFO-C14N-BEFORE-VERIFY** — `SignatureValue` is always computed/checked over the
  `CanonicalizationMethod`-canonicalized `SignedInfo`, never the raw bytes. *Violation:* text-
  level comparison admits comment/entity/CRLF-injection forgeries. *Lands:* chunk 7/8.
- **INV-ECDSA-P1363** — ECDSA `SignatureValue` is the fixed-width big-endian `r‖s` concatenation
  (IEEE P1363), never ASN.1 DER. *Violation:* interop failure with every conformant
  implementation. *Lands:* chunk 7.
- **INV-REF-IS-WHAT-APP-READS** — A verifier reports a reference as validated only for the exact
  node-set that was digested; the application must act on those nodes, not on same-named nodes
  resolved independently. *Violation:* signature-wrapping — attacker relocates signed content and
  injects a sibling the app reads instead. *Lands:* chunk 8.
- **INV-ALG-ALLOWLIST** — Verification accepts only algorithms (c14n, digest, signature, MAC) on
  an explicit allowlist; the document's declared algorithm is never trusted to select itself
  unchecked. *Violation:* downgrade / algorithm-substitution. *Lands:* chunk 8.
- **INV-KEYINFO-UNTRUSTED** — A key/cert taken from `KeyInfo` is trusted only after binding to a
  configured trust anchor (chain + policy); presence in `KeyInfo` alone confers no trust.
  *Violation:* attacker supplies their own key in `KeyInfo` and forges a "valid" signature.
  *Lands:* chunk 8.
- **INV-XADES-SIGNEDPROPS-COVERED** — A XAdES signature is well-formed only if `SignedProperties`
  is covered by a *validated* `ds:Reference` carrying
  `Type="http://uri.etsi.org/01903#SignedProperties"` that resolves to the exact
  `SignedProperties` element (not a same-typed decoy). *Violation:* the signing time / signing
  certificate are not actually signed ⇒ tamperable. *Enforced:* chunk 10 — `VerifyXAdES`
  (`signedPropertiesCovered`); tests `TestXAdESSignedPropertiesMustBeCovered`,
  `TestXAdESTypedReferenceMustResolveToSignedProperties`.
- **INV-XADES-SIGNINGCERT-BINDING** — XAdES-BES binds the signer's certificate: the
  `SigningCertificate(V2)` `CertDigest` must equal a digest of the certificate that actually
  verified the signature. *Violation:* certificate-substitution (e.g. swap `KeyInfo` cert for a
  same-key sibling, signature still "valid"). *Enforced:* chunk 10 — `VerifyXAdES`
  (`checkSigningCertificateBinding`); test `TestXAdESSigningCertBindingDetectsCertSwap`.
- **INV-TS-IMPRINT** — Each timestamp's RFC 3161 message imprint equals the digest of the
  canonicalized octet sequence the relevant XAdES clause prescribes (T = canonicalized
  `ds:SignatureValue`; All/Individual data-object timestamps = the concatenated processed octets of
  the covered non-SignedProperties references). *Violation:* the timestamp proves nothing about
  what it claims to cover. *Enforced:* chunk 12 — `verifyTimeStampToken` (`timestamp.go`); tests
  `TestXAdESSignatureTimeStampImprintMismatch`, `TestDataObjectsTimeStampExcludesSignedProperties`.
  TSA trust additionally requires the timeStamping EKU (RFC 3161 §2.3).
