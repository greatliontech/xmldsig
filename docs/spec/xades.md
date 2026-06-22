# XAdES (ETSI TS 101 903 v1.3.2 + v1.4.1)

Namespaces: `xades:` = `http://uri.etsi.org/01903/v1.3.2#`; `xadesv141:` =
`http://uri.etsi.org/01903/v1.4.1#` (imports v1.3.2). `ds:` is the core signature namespace.
Some Encoding/commitment URIs use `…/v1.2.2#`.

## 1. Attachment to the signature

All `QualifyingProperties` live in a single `ds:Object` inside the `ds:Signature`.

```
ds:Signature (Id="Sig")
  ds:SignedInfo
    ds:Reference URI="#SignedProps" Type="http://uri.etsi.org/01903#SignedProperties"  (digests SignedProperties)
    ds:Reference ... (the data object(s))
  ds:SignatureValue
  ds:KeyInfo?
  ds:Object
    xades:QualifyingProperties Target="#Sig"
      xades:SignedProperties Id="SignedProps"
        xades:SignedSignatureProperties
        xades:SignedDataObjectProperties?
      xades:UnsignedProperties?
        xades:UnsignedSignatureProperties?
```

- `QualifyingProperties/@Target` (required) = `#` + the `ds:Signature` `Id`.
- The `SignedProperties` `ds:Reference` **must** carry
  `Type="http://uri.etsi.org/01903#SignedProperties"` (version-independent URI — no `/v1.x.y`).
  This is **INV-XADES-SIGNEDPROPS-COVERED**.
- Counter-signature reference Type = `http://uri.etsi.org/01903#CountersignedSignature`.

## 2. SignedProperties

### SignedSignatureProperties (sequence, all optional)
- `SigningTime` — `xsd:dateTime`.
- `SigningCertificate` (`CertIDListType`) / `SigningCertificateV2` (`CertIDListV2Type`) — one or
  more `Cert`:
  - `CertDigest` = (`ds:DigestMethod`, `ds:DigestValue`) over the **DER-encoded certificate**.
  - V1: `IssuerSerial` = `ds:X509IssuerName` (RFC 4514 DN string) + `ds:X509SerialNumber`.
  - V2: `IssuerSerialV2` = base64 of the DER ESS `IssuerSerial` (RFC 5035 `ESSCertIDv2`) — avoids
    DN-string canonicalization ambiguity. Prefer V2 for new signatures.
  This is **INV-XADES-SIGNINGCERT-BINDING** (the BES certificate binding).
- `SignaturePolicyIdentifier` (EPES) — choice of `SignaturePolicyId` (`SigPolicyId`,
  `ds:Transforms`?, `SigPolicyHash`, `SigPolicyQualifiers`? with `SPURI`/`SPUserNotice`) or
  `SignaturePolicyImplied` (empty).
- `SignatureProductionPlace`/`V2` (`City?`, [V2: `StreetAddress?`,] `StateOrProvince?`,
  `PostalCode?`, `CountryName?`).
- `SignerRole`/`V2` (`ClaimedRoles?`, `CertifiedRoles`/`CertifiedRolesV2?`, [V2:
  `SignedAssertions?`]).

### SignedDataObjectProperties (sequence, all optional)
- `DataObjectFormat` (0..*) — `@ObjectReference` (required) → a `ds:Reference`; children
  `Description?`, `ObjectIdentifier?`, `MimeType`, `Encoding?`. **`MimeType` is required** (ETSI
  baseline / EN 319 132: a `DataObjectFormat` that is present must carry the data object's MIME
  type); the builder rejects an empty `MimeType`.
- `CommitmentTypeIndication` (0..*) — `CommitmentTypeId`; `ObjectReference`+ or
  `AllSignedDataObjects`; `CommitmentTypeQualifiers?`.
- `AllDataObjectsTimeStamp` (0..*), `IndividualDataObjectsTimeStamp` (0..*) —
  `XAdESTimeStampType`.

## 3. UnsignedSignatureProperties (choice, unbounded) — per level

| Element | Type | Level |
|---|---|---|
| `CounterSignature` | `CounterSignatureType` | any |
| `SignatureTimeStamp` | `XAdESTimeStampType` | **T** |
| `CompleteCertificateRefs` | `CompleteCertificateRefsType` | **C** |
| `CompleteRevocationRefs` | `CompleteRevocationRefsType` | **C** |
| `AttributeCertificateRefs`, `AttributeRevocationRefs` | (as above) | C (attr certs) |
| `SigAndRefsTimeStamp` | `XAdESTimeStampType` | **X type 1** |
| `RefsOnlyTimeStamp` | `XAdESTimeStampType` | **X type 2** |
| `CertificateValues` | `CertificateValuesType` | **X-L** |
| `RevocationValues` | `RevocationValuesType` | **X-L** |
| `AttrAuthoritiesCertValues`, `AttributeRevocationValues` | (as above) | X-L (attr) |
| `xadesv141:ArchiveTimeStamp` | `XAdESTimeStampType` | **A** |
| `xadesv141:TimeStampValidationData` | `ValidationDataType` | A support |

The complete set of v1.4.1 (`xadesv141`) additions is exactly two unsigned properties —
`TimeStampValidationData` and `ArchiveTimeStamp` (TS 101 903 v1.4.2 §8). The `*V2` properties
(`SigAndRefsTimeStampV2`, `RefsOnlyTimeStampV2`, `CompleteCertificateRefsV2`, …) are **not** part of
TS 101 903; they belong to its successor **ETSI EN 319 132-1**, which this project does not target
(README §2). They are therefore out of scope here.

The v1.3.2 `ArchiveTimeStamp` is **deprecated** (ambiguous coverage); this library generates only
the v1.4.1 `xadesv141:ArchiveTimeStamp` and verifies both.

**Ref structures:** `CompleteCertificateRefsType` → `CertRefs`/`Cert`(`CertDigest`,`IssuerSerial`).
`CompleteRevocationRefsType` → `CRLRefs?`(`CRLRef`(`DigestAlgAndValue`,`CRLIdentifier?`)),
`OCSPRefs?`(`OCSPRef`(`OCSPIdentifier`(`ResponderID`,`ProducedAt`,`@URI`),`DigestAlgAndValue?`)),
`OtherRefs?`. **Value structures:** `CertificateValuesType` → `EncapsulatedX509Certificate`*
/`OtherCertificate`*. `RevocationValuesType` → `CRLValues?`(`EncapsulatedCRLValue`+),
`OCSPValues?`(`EncapsulatedOCSPValue`+), `OtherValues?`. `EncapsulatedPKIDataType` = base64Binary +
`@Id? @Encoding?`.

## 4. Timestamp container (`XAdESTimeStampType`)

`Include`* , `ds:CanonicalizationMethod?`, (`EncapsulatedTimeStamp` | `XMLTimeStamp`)+ , `@Id?`.
`EncapsulatedTimeStamp` carries the base64 **RFC 3161 `TimeStampToken`** (a CMS `SignedData`).

**Message-imprint construction — INV-TS-IMPRINT.** For each timestamp, build the input octet
sequence, canonicalize each contributing item with the timestamp's `ds:CanonicalizationMethod` (or
the default XMLDSIG c14n if absent), concatenate in the prescribed order, digest, and that digest is
the RFC 3161 message imprint:

- **AllDataObjectsTimeStamp** — all `ds:SignedInfo/ds:Reference` *except* the `SignedProperties`
  reference, in document order.
- **IndividualDataObjectsTimeStamp** — a selected subset of those references (never the
  `SignedProperties` reference).
- **SignatureTimeStamp (T)** — the `ds:SignatureValue` element (and contents), canonicalized.
- **SigAndRefsTimeStamp (X-1)** — `ds:SignatureValue`, then `SignatureTimeStamp`+,
  `CompleteCertificateRefs`, `CompleteRevocationRefs`, `AttributeCertificateRefs?`,
  `AttributeRevocationRefs?` — those present and appearing before this timestamp, in document order.
- **RefsOnlyTimeStamp (X-2)** — `CompleteCertificateRefs`, `CompleteRevocationRefs`,
  `AttributeCertificateRefs?`, `AttributeRevocationRefs?` (refs only).

These imprints follow TS 101 903 §7.5.1.1 / §7.5.2.1 (the *Implicit* / not-distributed case: all
covered unsigned properties share the `UnsignedSignatureProperties` parent — which this library
always produces). The *distributed* case (§7.5.1.2 / §7.5.2.2, with explicit `Include` elements) is
not generated by this library; see [`docs/refs/ts-101903-v142.txt`](../refs/ts-101903-v142.txt).
- **xadesv141:ArchiveTimeStamp (A)** — in exact order: (1) every `ds:SignedInfo/ds:Reference`
  *including* the `SignedProperties` reference (document order, each processed per XMLDSIG, node-set
  results canonicalized); (2) `ds:SignedInfo`, `ds:SignatureValue`, `ds:KeyInfo` (if present);
  (3) the unsigned signature properties appearing *before* this `ArchiveTimeStamp`, in order —
  while doing so, `CertificateValues`/`RevocationValues`/`AttrAuthoritiesCertValues`/
  `AttributeRevocationValues` must be present (added if missing and not in `ds:KeyInfo`);
  (4) every `ds:Object` *except* the one holding `QualifyingProperties`. Repeatable (nesting guards
  against algorithm weakening); once an `ArchiveTimeStamp` exists, adding a new `ds:Object` breaks it.

## 5. Level definitions — what each adds

Hierarchy **BES → EPES → T → C → X → X-L → A**.

- **BES** — XMLDSIG + signed `SignedProperties`; signing-cert protection via `SigningCertificate(V2)`
  **or** a signed `ds:KeyInfo` reference (INV-XADES-SIGNINGCERT-BINDING). May add `SigningTime`,
  `DataObjectFormat`, `CommitmentTypeIndication`, `SignerRole`, `SignatureProductionPlace`,
  data-object timestamps, `CounterSignature`. **No** `SignaturePolicyIdentifier`.
- **EPES** — BES + `SignaturePolicyIdentifier`.
- **T** — + `SignatureTimeStamp` over the canonicalized `ds:SignatureValue`.
- **C** — T + `CompleteCertificateRefs` + `CompleteRevocationRefs` (+ `Attribute*Refs` if attribute
  certs). References only.
- **X** — C + `SigAndRefsTimeStamp` (type 1) and/or `RefsOnlyTimeStamp` (type 2).
- **X-L** — X + `CertificateValues` + `RevocationValues` (+ `AttrAuthoritiesCertValues` /
  `AttributeRevocationValues` for attribute certs).
- **A** — X-L + one or more `xadesv141:ArchiveTimeStamp` (+ `TimeStampValidationData` as needed).
  `CertificateValues`/`RevocationValues` must be present unless carried in `ds:KeyInfo`.

## 6. Counter-signatures & cert binding

- `CounterSignature` wraps a `ds:Signature` whose `ds:Reference` (Type
  `…01903#CountersignedSignature`) points at the parent `ds:SignatureValue`. May itself be XAdES and
  may nest.
- `SigningCertificate` `CertDigest` is computed over the **DER** cert; at verification the cert
  identified by `IssuerSerial`/`IssuerSerialV2` is hashed and compared to `CertDigest`.

## 8. Library API architecture (decided)

XAdES is implemented as a **single-package extension** of the core (not a separate package):
XAdES *is* a `ds:Signature` with qualifying properties, so it reuses the core `Signer`/`Verifier`
directly. Decisions:

- **Signed properties (BES, EPES) are produced at sign time**, because they are part of what is
  signed. A `*XAdESProperties` config on the `Signer` (nil ⇒ plain XML-DSig) makes the `Signer`
  build the `QualifyingProperties` `ds:Object` + the `SignedProperties` `ds:Reference`
  (`Type=http://uri.etsi.org/01903#SignedProperties`) and weave it into the same `SignedInfo`.
  The core `Sign` stays XAdES-agnostic — it signs whatever References + Objects it is handed; the
  XAdES layer prepares them. **XAdES requires a certificate** (for `SigningCertificate(V2)`), and
  the Signature carries an `Id` (the `QualifyingProperties/@Target`).
- **Unsigned properties (T, C, X, X-L, A) are added post-signing** via `Extend(sig, level, opts)`,
  because they annotate/timestamp the existing `SignatureValue` and need a TSA/OCSP. Levels nest:
  `Sign`(BES/EPES) → `Extend(T)` → `Extend(LT/X-L)` → `Extend(A)`.
- **Orthogonal to packaging** — XAdES composes with enveloped/enveloping/detached unchanged.
- **Network behind interfaces**: the TSA fetcher (RFC 3161) and OCSP/CRL fetchers are interfaces
  (`TSAClient` etc.) so callers can plug their own client; a digitorus-backed default is a
  constructor in the same package. The CMS/pkcs7 *parsing* needed for verification lives in the
  package.
- **Profiles** (named conformance presets bundling a coherent `Signer`/`Policy` config, e.g.
  FacturaE/KSeF/eIDAS-baseline) are added alongside these chunks as real targets appear — *not* an
  opaque `strict` boolean. Default value choices are pragmatic-secure; exact-baseline behavior is
  always reachable by setting fields explicitly.

Prefer `SigningCertificateV2`/`IssuerSerialV2` (base64 DER ESS IssuerSerial) by default to avoid
the `X509IssuerName` DN-string canonicalization interop trap; V1 + a custom issuer serializer is
the escape hatch for profiles that mandate it.

## 7. Verification obligations (per level)

A XAdES verifier performs core XML-DSig validation (core-signature.md §3) **and**:
- BES/EPES: confirm `SignedProperties` is signed; confirm `SigningCertificate(V2)` digest matches
  the certificate actually used; (EPES) match `SignaturePolicyIdentifier` against caller policy.
- T: verify each `SignatureTimeStamp` token (RFC 3161/CMS), confirm its imprint equals the
  canonicalized `ds:SignatureValue`, and that the signing cert was valid at the timestamp time.
- C/X: confirm refs resolve and digests match the embedded/known cert & revocation data.
- X-L: validate the certificate path and revocation status using the embedded values (offline
  validation at the relevant time).
- A: verify each archive timestamp's imprint per §4 and chain timestamps oldest→newest for
  long-term validity.
