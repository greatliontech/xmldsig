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
- **All XAdES levels**: BES, EPES, T, C, X (type 1 & 2), X-L, A (and baseline B-B, B-T, B-LT, B-LTA).

## 2. Governing standards (canonical specs)

Every standard below is **vendored** under [`../refs/`](../refs/) (the authoritative text the code
is audited against).

| Domain | Standard | Identifier used in this repo |
|---|---|---|
| Core signature | XML Signature Syntax and Processing 1.1 (W3C REC 2013-04-11) | `xmldsig-core1` |
| Canonical XML 1.0 | W3C REC 2001-03-15 | `c14n10` |
| Canonical XML 1.1 | W3C REC 2008-05-02 | `c14n11` |
| Exclusive C14N 1.0 | W3C REC 2002-07-18 | `exc-c14n` |
| XPath Filter 2.0 | W3C REC 2002-11-08 | `xpath-filter2` |
| XPath 1.0 | W3C REC 1999-11-16 | `xpath10` |
| XML 1.0 (5th ed.) | W3C REC 2008-11-26 (§3.1 Unique Att Spec, §3.3.3 attr-value normalization) | `xml10` |
| **Advanced signatures (target)** | **ETSI EN 319 132-1 V1.3.1 (2024-07)** — XAdES baseline signatures | `en319132` |
| Advanced signatures (legacy ref) | ETSI TS 101 903 V1.4.2 — superseded building blocks; same namespaces | `ts101903` |
| Signature validation | ETSI EN 319 102-1 V1.4.1 (2024-06) — §5.3 Basic, §5.5 With Time, §5.6 Archival | `en319102` |
| RFC 3161 timestamp | IETF RFC 3161 + RFC 5816 (ESSCertIDv2) | `rfc3161` |
| ESS `IssuerSerial` | IETF RFC 5035 (ESSCertIDv2) | `rfc5035` |
| OCSP | IETF RFC 6960 | `ocsp` |

### 2.1 XAdES version decision (normative)

The standard lineage is: 2003 W3C Note (XAdES **v1.1.1**, ns `…/01903/v1.1.1#`) → ETSI **TS 101 903**
v1.2.2 / v1.3.2 / v1.4.1 (ns `…/v1.2.2#`, `…/v1.3.2#`, `…/v1.4.1#`) → ETSI **EN 319 132-1** (the
current standard, which *supersedes* TS 101 903 and is what eIDAS / EU e-invoicing reference via the
XAdES **baseline** profiles).

This library **targets ETSI EN 319 132-1 V1.3.1 (2024-07)**. EN 319 132-1 reuses the v1.3.2 /
v1.4.1 XML namespaces (no new namespace) and its Part 1 defines both the **building blocks** and
the four **baseline** levels (B-B / B-T / B-LT / B-LTA). The modern, mandated forms are the V2
properties (`SigningCertificateV2` §5.2.2, `SigAndRefsTimeStampV2`, `CompleteCertificateRefsV2`,
…); the V1 forms (`SigningCertificate` with the DN-string `X509IssuerName`) are **legacy** (the
DN-string canonicalization ambiguity is why baseline mandates V2). Legacy XAdES v1.2.2 elements
(`http://uri.etsi.org/01903/v1.2.2#`) and versioned `#SignedProperties` `Reference/@Type` URIs
(`.../v1.2.2#SignedProperties`, `.../v1.3.2#SignedProperties`, `.../v1.4.1#SignedProperties`) are
rejected by default and accepted only when `Policy.AllowLegacyXAdES` is enabled (such as in
`FacturaePolicy`); `CheckBaseline` always enforces the version-independent URI required by EN 319 132-1.

TS 101 903 V1.4.2 remains vendored (`../refs/ts-101903-v142.txt`) as the **legacy / building-block
reference** — many element definitions and imprint constructions are normatively identical and EN
319 132 cites it. The 2003 v1.1.1 Note is out of scope.

**Baseline ↔ legacy level mapping** (this library implements the building blocks; the baseline
levels are profiles over them):

| Baseline (EN 319 132) | Adds | Legacy (TS 101 903) equivalent |
|---|---|---|
| **B-B** | SignedProperties + `SigningCertificateV2` | BES / EPES |
| **B-T** | `SignatureTimeStamp` | T |
| **B-LT** | `CertificateValues` + `RevocationValues` (embedded values) | ~X-L (skips the C/X refs model) |
| **B-LTA** | `ArchiveTimeStamp` + `TimeStampValidationData` | A |

The legacy **C** (`CompleteCertificateRefs`/`CompleteRevocationRefs`) and **X**
(`SigAndRefsTimeStamp`/`RefsOnlyTimeStamp`) building blocks are *not* on the baseline path
(EN 319 132 §6.4); they are implemented for legacy interop only.

## 3. Dependency policy

Per the project convention "prefer stdlib / `golang.org/x/...`; ask before adding third-party":

| Need | Source | Status |
|---|---|---|
| XML tree (prefix-preserving) | `github.com/beevik/etree` | **approved** by owner |
| Sign/verify (RSA, ECDSA, Ed25519, DSA-verify) | `crypto/*` stdlib | stdlib |
| Cert / CRL parsing, `IssuerSerial` | `crypto/x509`, `crypto/x509/pkix` | stdlib |
| OCSP request/response | `golang.org/x/crypto/ocsp` | x/ (Go-team) |
| RFC 3161 timestamp request/parse (XAdES-T+) | `github.com/digitorus/timestamp` | **approved + pinned** |
| PKCS7 / CMS (timestamp & OCSP tokens) | `github.com/digitorus/pkcs7` | **approved + pinned** |
| Property-based testing (test-only) | `pgregory.net/rapid` | **approved + pinned** (test-only) |

The canonicalization engine is **hand-written** on top of etree. etree's `WriteSettings`
"canonical" flags are *not* C14N and must not be used for canonical output.

## 4. Specification map

The **authoritative normative text is the vendored standard itself** in [`../refs/`](../refs/) — code
is audited against those, not against any paraphrase. Code comments cite the real standard +
clause directly. The map of concept → governing document:

- Canonicalization → `../refs/xml-c14n-1.0.html`, `xml-c14n-1.1.html`, `xml-exc-c14n-1.0.html`.
- `ds:Signature` model, generation/validation, reference processing, transforms, algorithms,
  KeyInfo → `../refs/xmldsig-core1.html` (+ `xmldsig-core-schema.xsd`).
- XAdES qualifying properties, baseline levels (B-B/B-T/B-LT/B-LTA), the mandated **V2** forms and
  Table 2 conformance → `../refs/en-319132-1-v131.txt` (**ETSI EN 319 132-1 V1.3.1**, the target).
  `../refs/ts-101903-v142.txt` (TS 101 903 V1.4.2) is the **legacy / building-block reference** only
  (same v1.3.2 / v1.4.1 namespaces; consult it for low-level property structure, not for what to emit).
- Signature **validation** procedures (status indications, the §5.3/§5.5/§5.6 SVA, POE) →
  `../refs/en-319102-1-v141.txt` (ETSI EN 319 102-1 V1.4.1).
- Electronic timestamps → `../refs/rfc3161.txt` + `../refs/rfc5816.txt`; certificate revocation →
  `../refs/rfc6960.txt` (OCSP) and RFC 5280 (CRL/PKIX path validation).

This `README.md` holds the engineering contract not found in any standard: the **project
invariants** (§6), dependency policy (§3), API boundary (§5), and version decision (§2.1).
[`security.md`](security.md) holds the verifier threat model (signature wrapping, duplicate
attributes/IDs, algorithm downgrade, transform abuse).

## 5. Public API boundary

**Tree representation boundary.** The public API speaks opaque `*xmldsig.Document` /
`*xmldsig.Element` wrappers, never `beevik/etree` types directly, so consumers are not coupled
to that dependency in their own code. Each public entry point unwraps at the boundary and wraps
results. `beevik/etree` appears in the public API *only* on the explicit interop seam —
`FromEtree` / `FromEtreeElement` (wrap) and `(*Document).Etree()` / `(*Element).Etree()` (unwrap).

**Verified payload extraction.** Consumers read only the verified, digested payload without
importing `beevik/etree`:

- `(*Result).DataReferences()` returns the `ValidatedReference`s representing signed application
  payloads, excluding `SignedProperties`, `CountersignedSignature`, `ds:Manifest`,
  `ds:Signature`/`ds:SignedInfo`/`ds:SignatureValue` targets, empty-`DigestInput` `ds:Signature`
  subtrees, and any same-document reference whose target is or lies inside `ds:KeyInfo` or
  `xades:QualifyingProperties`.
- `ValidatedReference.DigestInput` holds a defensive copy of the exact post-transform octets hashed
  for `Reference.DigestValue`.
- `(*ValidatedReference).PayloadBytes()` is the canonical payload accessor operating strictly on
  `DigestInput` (never reading the live untrusted DOM): for whole-document (`URI=""`), `#id` element,
  detached, and `AlgBase64` references it returns a copy of `DigestInput`; for enveloping `ds:Object`
  references (without `AlgBase64`) it parses `DigestInput`, requires an XML-compatible `MimeType`,
  no `Encoding`, whitespace-only surrounding character data, and a single payload child element, and
  canonicalizes that child under Canonical XML 1.1 (materializing signed namespace bindings,
  `xml:lang`, `xml:space`, and `xml:base` from `ds:Object` without copying `ds:Object`'s `xml:id` or
  inheriting unsigned ancestor attributes from `ds:Signature`).
- `ValidatedReference.Element` wraps the resolved same-document DOM element (`Tag()`,
  `NamespaceURI()`, `Text()`, `Children()`, `CanonicalBytes()`), and is `nil` for whole-document
  (`URI=""`), external, octet-producing (`AlgBase64`), and empty-output (`len(DigestInput) == 0`)
  references.

```
package xmldsig

// Canonicalization
type Canonicalizer interface {
    Canonicalize(nodes ...*Element) ([]byte, error)
    Algorithm() AlgorithmID
}

// Opaque tree wrappers + etree interop seam
type Document struct{ /* wraps *etree.Document */ }
type Element  struct{ /* wraps *etree.Element  */ }
func Parse(data []byte, opts ...ParseOption) (*Document, error)
func FromEtree(*etree.Document) *Document; func (d *Document) Etree() *etree.Document
func FromEtreeElement(*etree.Element) *Element; func (e *Element) Etree() *etree.Element

// Signing
type Signer struct { /* key, cert chain, c14n, digest+sig algs, packaging, xades opts */ }
func (s *Signer) SignEnveloped(doc *Document, target *Element) (*Element, error)

// Verifying — two surfaces over the same trust core:
//   Verify / VerifyXAdES → (*Result / *XAdESResult, error) strict trust-anchored verification
//   Validate             → *ValidationReport               EN 319 102-1 PASSED/FAILED/INDETERMINATE
type Verifier struct { /* trust roots, allowed algorithms, time source, revocation policy */ }
func (v *Verifier) Verify(doc *Document, sigEl *Element) (*Result, error)
func (v *Verifier) VerifyXAdES(doc *Document, sigEl *Element) (*XAdESResult, error)
func (v *Verifier) Validate(doc *Document, sigEl *Element, process ValidationProcess) *ValidationReport
```

**EN 319 102-1 integrity-first reporting.** `Verifier.Validate` always executes full cryptographic
verification (`SignedInfo` signature, all `ds:Reference` digests, key-strength and algorithm policy)
and XAdES structural/binding invariants (`INV-XADES-SIGNEDPROPS-COVERED`,
`INV-XADES-SIGNINGCERT-BINDING`, `INV-TS-IMPRINT`, `INV-XADES-VALUE-WELLFORMED`,
`INV-XADES-REF-VALUE-MATCH`) even when X.509 certificate-chain or TSA trust returns `Indeterminate`
(such as `NoCertificateChainFound` when `Verifier.Roots == nil`, `OutOfBoundsNoPOE` on an expired
certificate without POE, or untrusted TSA roots). Whenever cryptographic and XAdES structural
verification succeed, `ValidationReport.SigningCert` and `ValidationReport.XAdES` are populated
(with `Chains == nil` when X.509 chain building did not establish a trusted chain); any cryptographic
failure, reference digest mismatch, or XAdES structural/imprint violation leaves `SigningCert` and
`XAdES` nil.

### 5.1 XAdES API architecture

XAdES is a **single-package extension** of the core (not a separate package): XAdES *is* a
`ds:Signature` with qualifying properties, so it reuses the core `Signer`/`Verifier`.

- **Signed properties (BES, EPES) are produced at sign time** — a `*XAdESProperties` on the
  `Signer` (nil ⇒ plain XML-DSig) builds the `QualifyingProperties` `ds:Object` + the
  `SignedProperties` `ds:Reference` (`Type=http://uri.etsi.org/01903#SignedProperties`) into the
  same `SignedInfo`. The core `Sign` stays XAdES-agnostic. XAdES requires a certificate, and the
  Signature carries an `Id` (the `QualifyingProperties/@Target`).
- **Unsigned properties (T, C, X, X-L, A) are added post-signing** via the per-level functions
  `ExtendT` / `ExtendC` / `ExtendX` / `ExtendLT` / `ExtendLTA` — each takes its required input (a TSA
  client, the certificate/revocation references, or the validation-data values) as a parameter and a
  level-specific `*Options` struct for the rest, so a field that does not apply to a level is
  unrepresentable. They annotate/timestamp the existing `SignatureValue` and need a TSA/OCSP.
- **Orthogonal to packaging** (enveloped/enveloping/detached compose unchanged).
- **Network behind interfaces** — `TSAClient` (RFC 3161) and OCSP/CRL fetchers are interfaces;
  a digitorus-backed default is a constructor in-package. CMS/pkcs7 parsing lives in-package.
- **Profiles** (`EIDASPolicy`, `FacturaePolicy`) bundle explicit `Policy` configurations for real
  interoperability targets rather than an opaque `strict` boolean. Defaults are strict; exact
  baseline conformance is enforced via `CheckBaseline` / `Verifier.RequireBaseline`.
- Prefer `SigningCertificateV2`/`IssuerSerialV2` by default (avoids the `X509IssuerName` DN-string
  canonicalization interop trap); V1 is supported for profiles that require it.

## 6. Project invariants

Every invariant below is enforced in production code and pinned by tests:

- **INV-C14N-DETERMINISM** — For a fixed input node-set and algorithm, canonical output is a
  byte-for-byte deterministic function of the input. *Violation:* two runs (or a re-serialize
  round-trip) produce differing octets ⇒ signatures randomly fail. *Enforced by:*
  `TestCanonicalizeDeterministic` (`internal/c14n/c14n_test.go`), `TestC14NW3CGoldenVectors`
  (`c14n_w3c_golden_test.go`).
- **INV-C14N-NS-MINIMAL** — Exclusive C14N emits a namespace declaration iff the prefix is visibly
  utilized by the node (or is in `PrefixList`) and not already output with the same value by the
  nearest output ancestor that utilizes it. *Violation:* moving a signed subtree into a new XML
  context changes its canonical form ⇒ valid signature breaks. *Enforced by:*
  `TestExclusiveRelocationStability` (`internal/c14n/exclusive_test.go`).
- **INV-DIGEST-OVER-TRANSFORMED** — The digest in a `Reference` is computed over the *output of
  the full transform chain*, in order, never over the raw referent, and `ValidatedReference.DigestInput`
  exposes a defensive copy of those exact octets. *Violation:* signer/verifier digest different
  octets ⇒ false reject or a transform that strips content is ignored. *Enforced by:*
  `validateReferences` (`verifier.go`), `referenceDigestInput` (`reference.go`),
  `TestEnvelopedTransformExcludesSignature` (`reference_test.go`).
- **INV-SIGNEDINFO-C14N-BEFORE-VERIFY** — `SignatureValue` is always computed and checked over the
  `CanonicalizationMethod`-canonicalized `SignedInfo`, never raw XML text. *Violation:* text-level
  comparison admits comment/entity/CRLF-injection forgeries. *Enforced by:* `signInPlace` /
  `fillSignatureValue` (`signer.go`), `verifyChecked` (`verifier.go`),
  `TestVerifyRoundTripAllAlgorithms` (`verifier_test.go`).
- **INV-ECDSA-P1363** — ECDSA `SignatureValue` is the fixed-width big-endian `r‖s` concatenation
  (IEEE P1363), never ASN.1 DER. *Violation:* interop failure with conformant XML-DSig stacks.
  *Enforced by:* `encodeECDSAP1363` / `decodeECDSAP1363` (`ecdsa.go`),
  `TestDecodeECDSAP1363RejectsWrongLength` (`ecdsa_test.go`), `TestSignatureInteropOpenSSL`
  (`signature_openssl_test.go`).
- **INV-REF-IS-WHAT-APP-READS** — A verifier reports a reference as validated only for the exact
  post-transform bytes that were digested (`ValidatedReference.DigestInput` and
  `ValidatedReference.PayloadBytes()`, with `Element == nil` on octet-producing (`AlgBase64`) or
  empty-output (`len(DigestInput) == 0`) references);
  applications consume `Result.DataReferences()` and `PayloadBytes()`, never re-resolving nodes by
  name or reading live pre-transform DOM subtrees. *Violation:* signature-wrapping or live-DOM vs
  digest differential (e.g. `AlgBase64` child elements, unsigned `ds:Signature` ancestor `xml:*`
  attributes, or `#id` signature subtrees stripped to empty octets). *Enforced by:*
  `validateReferences` / `DataReferences` / `PayloadBytes` (`verifier.go`),
  `TestVerifyValidatedReferenceIdentity` (`verifier_test.go`), `TestFacturaePayloadExtraction`
  (`facturae_test.go`), `TestPayloadBytesDigestInputIsolation` (`security_hardening_test.go`).
- **INV-DUP-ID-REJECTED** — Same-document `#id` resolution fails closed whenever two elements carry
  the target ID value OR a single matched element carries more than one recognized ID attribute
  (`Id`, `xml:id`, or caller-registered ID names). *Violation:* parser or resolver differential lets
  `SignedInfo` digest one element while application logic or ID lookup resolves another. *Enforced by:*
  `resolveID` (`idresolve.go`), `TestResolveIDDuplicateIsHardError` (`idresolve_test.go`),
  `TestVerifyDuplicateIDRejected` (`verifier_test.go`), `TestSingleElementMultipleIDAttrsRejected`
  (`security_hardening_test.go`).
- **INV-DUP-ATTR** — XML documents must be valid UTF-8 (allowing at most one leading UTF-8 BOM
  `#xFEFF` per XML 1.0 §4.3.3) with a single root element, whitespace-only top-level character data,
  legal XML Namespaces 1.0 §2/§3 declarations, and zero duplicate
  `xmlns`/`xmlns:prefix`, QName, or expanded `{namespaceURI, localName}` attributes
  (`ErrDuplicateAttribute` enforced by `CheckTraversalLimits` at `Parse` and every verifier entry
  point), and structural XML-DSig/XAdES attribute lookups match only unprefixed (`Space == ""`)
  attributes unless a standard namespace (`xml:id`) applies. *Violation:* parser differential
  (`etree` first-attribute-wins vs `encoding/xml` last-attribute-wins or `SelectAttr` prefix
  wildcarding) smuggles shadowed attributes past verification. *Enforced by:* `CheckTraversalLimits`
  (`internal/xmltree/parse.go`), `unprefixedAttr` (`parse_signature.go`),
  `TestParseRejectsDuplicateAttributes` (`internal/xmltree/normalize_test.go`),
  `TestDuplicateAttrRejectedOnFromEtreeAndForeignPrefixedAttrsIgnored` (`security_hardening_test.go`).
- **INV-ALG-ALLOWLIST** — Verification accepts only algorithms (canonicalization, digest, signature,
  MAC, transform, `SigningCertificate` `CertDigest`, and unsigned timestamp canonicalization/digest)
  on the active `Policy` allowlist and enforces minimum key sizes on every verification key including
  `KeyFunc` keys. *Violation:* algorithm downgrade or key-strength bypass selected by an untrusted
  document. *Enforced by:* `checkAlgorithms` / `extractSigningKey` (`verifier.go`), `timestampC14N` /
  `parseTimeStampToken` (`timestamp.go`), `TestVerifyEnforcesAllowlistPerAlgorithmClass`
  (`verifier_test.go`), `TestTimestampC14NAllowList` (`cover_timestamp_lta_test.go`),
  `TestKeyFuncEnforcesKeyStrength` (`security_hardening_test.go`).
- **INV-KEYINFO-UNTRUSTED** — A key or certificate taken from `KeyInfo` is trusted in `Verify` /
  `VerifyXAdES` only after binding to a configured trust anchor (`Roots`, `TrustedKeys`, or
  `KeyFunc`); presence in `KeyInfo` alone never establishes chain trust, and `Validate` without
  matching trust roots reports `Indeterminate` (`NoCertificateChainFound`), never `Passed`.
  *Violation:* attacker supplies a self-signed certificate in `KeyInfo` and passes verification.
  *Enforced by:* `extractSigningKey` / `validateChain` (`verifier.go`),
  `TestVerifyUntrustedCertificateRejected` (`verifier_test.go`), `TestKeyValueRoundTrip`
  (`keyinfo_test.go`), `TestValidateNilRootsNoCertificateChainFound` (`security_hardening_test.go`).
- **INV-XADES-SIGNEDPROPS-COVERED** — A XAdES signature is valid only if XAdES `maxOccurs="1"`
  container cardinality holds and `SignedProperties` is covered by a *validated* `ds:Reference`
  carrying `Type="http://uri.etsi.org/01903#SignedProperties"` (or a versioned `v1.2.2#`/`v1.3.2#`/
  `v1.4.1#SignedProperties` URI only when `Policy.AllowLegacyXAdES` is enabled), canonicalization-only
  transforms, non-empty `DigestInput`, and whose resolved element is the exact `SignedProperties`
  element inside this signature's `QualifyingProperties`.
  *Violation:* signing time or signing certificate properties are unsigned, stripped to empty octets,
  shadowed by a duplicate container, or bound to a decoy element. *Enforced by:*
  `validateXAdESCardinality` (`xades.go`), `signedPropertiesCoveredOpts` (`xades_verify.go`),
  `TestXAdESSignedPropertiesMustBeCovered` and `TestXAdESTypedReferenceMustResolveToSignedProperties`
  (`xades_test.go`).
- **INV-XADES-SIGNINGCERT-BINDING** — XAdES-BES binds the cryptographically verified signing
  certificate (`verifyXAdESCertEl`, shared by `selectSigningCertificate` and
  `checkSigningCertificateBinding`, enforcing `Policy.Digest`): for `SigningCertificateV2`, `Cert[0]`'s
  `CertDigest` (and, when present, DER `IssuerSerialV2` `GeneralNames` `directoryName` +
  `serialNumber`) must match the signing certificate (EN 319 132-1 §5.2.2); for legacy V1
  `SigningCertificate`, every `Cert` must carry a well-formed `CertDigest` and `IssuerSerial`
  (non-empty `ds:X509IssuerName` and decimal `ds:X509SerialNumber`), and at least one `Cert` entry
  must match the signing certificate's digest and serial number (TS 101 903 §7.2.2); when both V1
  and V2 are present, both must hold; when neither is present, verification fails unless
  `Policy.AllowKeyInfoReferenceBinding` is enabled and `ds:KeyInfo` containing the signing
  certificate's `X509Certificate` is covered by a validated non-stripping `ds:Reference` (TS 101 903
  §4.4.1); and `ProcessArchival` (`buildLTAContextParsed`) always validates the already-verified
  `SigningCert` rather than re-selecting an unverified leaf. *Violation:* certificate substitution
  where an attacker swaps or prepends another certificate in `KeyInfo`. *Enforced by:*
  `checkSigningCertificateOrKeyInfoBinding` / `verifyXAdESCertEl` (`xades_verify.go`),
  `buildLTAContextParsed` (`lta.go`), `TestXAdESSigningCertBindingDetectsCertSwap` (`xades_test.go`),
  `TestUnorderedX509DataAndSigningCertBinding` and `TestArchivalUsesVerifiedSigningCert`
  (`security_hardening_test.go`).
- **INV-TS-IMPRINT** — Each RFC 3161 timestamp's message imprint equals the digest of the
  canonicalized octet sequence prescribed by the governing XAdES clause (`SignatureTimeStamp` over
  canonicalized `ds:SignatureValue`, data-object timestamps over processed reference octets, X
  timestamps over signature + C-ref properties, `ArchiveTimeStamp` over references + signed
  properties + preceding unsigned properties + qualifying `ds:Object`s), and the embedded TSA signer
  certificate must carry critical `id-kp-timeStamping` EKU (RFC 3161 §2.3). *Violation:* a timestamp
  token proves nothing about the signature or objects it claims to cover. *Enforced by:*
  `verifyTimeStampToken` / `parseTimeStampToken` (`timestamp.go`),
  `TestXAdESSignatureTimeStampImprintMismatch` (`timestamp_test.go`),
  `TestXAdESArchiveTimeStampImprintMismatch` (`xades_lta_test.go`),
  `TestXAdESXTimeStampCoversReferences` (`xades_x_test.go`).
- **INV-XADES-VALUE-WELLFORMED** — Embedded `CertificateValues`, `RevocationValues`, and
  `TimeStampValidationData` elements must decode to well-formed DER X.509 certificates, CRLs, or
  OCSP responses at both `Extend*` and verification time. *Violation:* malformed validation material
  is silently ignored, hiding corrupted archival evidence or causing false validation outcomes.
  *Enforced by:* `parseCertificateValuesOpts` / `parseRevocationValuesOpts` (`xades_lt.go`),
  `TestXAdESExtendLTRejectsMalformedBuildInput` and `TestXAdESValueWellformedOnVerify`
  (`xades_lt_test.go`).
- **INV-XADES-REF-VALUE-MATCH** — Wherever `CompleteCertificateRefs(V2)` or
  `CompleteRevocationRefs` shares a certificate or revocation identity with embedded
  `CertificateValues` or `RevocationValues`, the reference digest must equal the embedded DER value's
  digest. *Violation:* C-level references and X-L embedded values diverge without detection.
  *Enforced by:* `validateRefValueConsistency` (`xades_lt.go`), `TestXAdESRefValueConsistency`
  (`xades_lt_test.go`), `TestCertRefMatchesCert` (`ref_matching_test.go`).
- **INV-REVOCATION-AUTHENTIC** — A CRL or OCSP response is honored only when its cryptographic
  signature verifies against the chain-validated issuer certificate (or an issuer-signed delegated
  OCSP responder carrying `id-kp-OCSPSigning`, or an indirect CRL authority authorized via
  `IssuingDistributionPoint`). *Violation:* attacker supplies a forged CRL/OCSP response to cause
  false revocation (`Failed`) or false good status (`Passed`). *Enforced by:* `certRevocationStatus` /
  `checkChainRevocation` (`revocation.go`), `TestRevocationForgedCRLIgnored`,
  `TestRevocationForgedOCSPIgnored`, and `TestRevocationDelegatedResponderRequiresEKU`
  (`revocation_test.go`).
- **INV-COUNTERSIG-BINDS-PARENT** — A XAdES `CounterSignature` must contain a validated
  `ds:Reference` carrying `Type="http://uri.etsi.org/01903#CountersignedSignature"`,
  canonicalization-only transforms, and non-empty `DigestInput` whose resolved element is the
  enclosing signature's exact `ds:SignatureValue` element. *Violation:* an attacker transplants a
  valid counter-signature from another signature or strips `ds:SignatureValue` via a
  signature-excluding transform. *Enforced by:*
  `VerifyCounterSignature` / `VerifyCounterSignatures` (`counter_signature.go`),
  `TestCounterSignatureBindingRejectsWrongParent` (`counter_signature_test.go`).
