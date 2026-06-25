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
| XML 1.0 (5th ed.) | W3C REC 2008-11-26 (§3.3.3 attr-value normalization) | `xml10` |
| **Advanced signatures (target)** | **ETSI EN 319 132-1 V1.3.1 (2024-07)** — XAdES baseline signatures | `en319132` |
| Advanced signatures (legacy ref) | ETSI TS 101 903 V1.4.2 — superseded building blocks; same namespaces | `ts101903` |
| RFC 3161 timestamp | IETF RFC 3161 + RFC 5816 (ESSCertIDv2) | `rfc3161` |
| ESS `IssuerSerial` | IETF RFC 5035 (ESSCertIDv2) | `rfc5035` |
| OCSP | IETF RFC 6960 | `ocsp` |

### 2.1 XAdES version decision (normative)

The standard lineage is: 2003 W3C Note (XAdES **v1.1.1**, ns `…/01903/v1.1.1#`) → ETSI **TS 101 903**
v1.3.2 + v1.4.1 (ns `…/v1.3.2#`, `…/v1.4.1#`) → ETSI **EN 319 132-1** (the current standard, which
*supersedes* TS 101 903 and is what eIDAS / EU e-invoicing reference via the XAdES **baseline**
profiles).

This library **targets ETSI EN 319 132-1 V1.3.1 (2024-07)**. EN 319 132-1 reuses the v1.3.2 /
v1.4.1 XML namespaces (no new namespace) and its Part 1 defines both the **building blocks** and
the four **baseline** levels (B-B / B-T / B-LT / B-LTA). The modern, mandated forms are the V2
properties (`SigningCertificateV2` §5.2.2, `SigAndRefsTimeStampV2`, `CompleteCertificateRefsV2`,
…); the V1 forms (`SigningCertificate` with the DN-string `X509IssuerName`) are **legacy** (the
DN-string canonicalization ambiguity is why baseline mandates V2).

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
| RFC 3161 timestamp request/parse (XAdES-T+) | `github.com/digitorus/timestamp` | **approved + pinned**; wired at chunk 12 |
| PKCS7 / CMS (timestamp & OCSP tokens) | `github.com/digitorus/pkcs7` | **approved + pinned**; wired at chunk 12 |

The canonicalization engine is **hand-written** on top of etree. etree's `WriteSettings`
"canonical" flags are *not* C14N and must not be used for canonical output.

## 4. Specification map

The **authoritative normative text is the vendored standard itself** in [`../refs/`](../refs/) — code
is audited against those, not against any paraphrase (a paraphrase layer previously drifted and
mislabeled the XAdES V2 properties, so it was removed). Code comments cite the real standard +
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
invariants** (§6), dependency policy (§3), API shape (§5), and version decision (§2.1).
[`security.md`](security.md) holds the verifier threat model (signature wrapping, algorithm
downgrade, transform abuse).

## 5. Public API shape (informative, refined per chunk)

**Tree representation boundary (decided).** The public API speaks opaque `*xmldsig.Document` /
`*xmldsig.Element` wrappers, never the `beevik/etree` types directly, so consumers are not coupled
to that dependency in their own code. The library still uses etree internally as its working tree;
each public entry point unwraps at the boundary and wraps results. etree appears in the public API
*only* on a small, clearly-labelled interop seam — `FromEtree` / `FromEtreeElement` (wrap) and
`(*Document).Etree()` / `(*Element).Etree()` (unwrap) — the escape hatch for callers that build or
inspect the tree with etree directly. The verified-node-identity contract is preserved through the
wrapper: `ValidatedReference.Element` wraps the exact digested node and `Etree()` returns it
(INV-REF-IS-WHAT-APP-READS).

```
package xmldsig

// Canonicalization
type Canonicalizer interface {
    Canonicalize(nodes ...*etree.Element) ([]byte, error)   // internal working type; not a public entry point
    Algorithm() AlgorithmID
}

// Opaque tree wrappers + the etree interop seam (the only place etree appears publicly)
type Document struct{ /* wraps *etree.Document */ }
type Element  struct{ /* wraps *etree.Element  */ }
func Parse(data []byte, opts ...ParseOption) (*Document, error)
func FromEtree(*etree.Document) *Document; func (d *Document) Etree() *etree.Document
func FromEtreeElement(*etree.Element) *Element; func (e *Element) Etree() *etree.Element

// Signing
type Signer struct { /* key, cert chain, c14n, digest+sig algs, packaging, xades opts */ }
func (s *Signer) SignEnveloped(doc *Document, target *Element) (*Element, error)

// Verifying — two surfaces over the same trust core:
//   Verify*   → (*Result, error)        boolean/error contract (XML-DSig + XAdES)
//   Validate* → *ValidationReport        EN 319 102-1 three-valued PASSED/FAILED/INDETERMINATE
type Verifier struct { /* trust roots, allowed algorithms, time source, revocation policy */ }
func (v *Verifier) Verify(doc *Document, sigEl *Element) (*Result, error)

// One Validate entry point selects the EN 319 102-1 process (§5.3 / §5.5 / §5.6) via an argument,
// rather than three near-identical methods:
func (v *Verifier) Validate(doc *Document, sigEl *Element, process ValidationProcess) *ValidationReport
// ValidationProcess: ProcessBasic (§5.3) ⊂ ProcessWithTime (§5.5) ⊂ ProcessArchival (§5.6)
```

The concrete API is settled chunk by chunk; this block only fixes the top-level entry points.

### 5.1 XAdES API architecture (decided)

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
- **Profiles** (named conformance presets bundling a `Signer`/`Policy` config) are added as real
  targets appear — *not* an opaque `strict` boolean. Defaults are pragmatic-secure; exact-baseline
  behavior is always reachable by setting fields explicitly.
- Prefer `SigningCertificateV2`/`IssuerSerialV2` by default (avoids the `X509IssuerName` DN-string
  canonicalization interop trap); V1 is the escape hatch for profiles that mandate it.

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
