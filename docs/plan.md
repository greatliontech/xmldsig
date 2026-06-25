# Implementation Plan

Roadmap derived from [`spec/`](spec/). Not authoritative — the spec is. Each chunk is
commit-sized, lands tests green, and runs the adversarial review loop independently. Chunk numbers
are stable references (used by `Lands:` triggers and spec invariants).

Legend: ☐ todo · ◐ in progress · ☑ done.

## Foundation — core XML-DSig

- ☑ **1. Scaffolding + algorithm registry.** `go.mod` + etree dep; package layout
  (`xmldsig`, `internal/c14n`, `internal/xmltree`); algorithm URI constants (all c14n, digest,
  signature, MAC URIs from the spec); `AlgorithmID` type; `Canonicalizer` interface; digest &
  signature algorithm registry (URI ↔ `crypto.Hash` / signer-verifier), incl. ECDSA P1363 codec
  (INV-ECDSA-P1363) and its round-trip tests. No c14n bodies yet. *(committed 0f0ac2a)*
- ☑ **2. Namespace context + C14N 1.0 (±comments).** NS-context model over etree (in-scope
  prefix resolution); attribute/namespace C14N sort; escaping tables; document-order serializer;
  inclusive superfluous-namespace rule. W3C c14n10 §3.1 vector. *Lands INV-C14N-DETERMINISM.*
  Also pulled forward (per user request): `internal/xmltree.Parse` with XML §3.3.3 attribute-value
  normalization (fuzz-tested) and DTD rejection; vendored reference specs under `docs/refs/`.
- ☑ **3. C14N 1.1 (±comments).** `xml:lang`/`xml:space` simple inheritance, `xml:id`
  non-inheritance, `xml:base` modified-RFC-3986 join (§2.4 vectors). V10/V11 equivalence pinned.
- ☑ **4. Exclusive C14N 1.0 (±comments).** Visibly-utilized emission, `PrefixList`/`#default`,
  no `xml:*` import. Relocation-stability vectors + a differential test against `xmllint
  --exc-c14n`. *Lands INV-C14N-NS-MINIMAL.* **The three C14N families are now complete.**
- ☑ **5. Signature data model.** Typed views over etree (each retains its `*etree.Element` for
  canonicalization) + parser for `Signature`/`SignedInfo`/`Reference`/`Transforms`/`KeyInfo`
  (skeleton)/`Object`/`Manifest`/`SignatureProperties`; exactly-one cardinality enforced
  (anti-wrapping); ID resolution with duplicate-ID hard error (INV-DUP-ID-REJECTED). Also fixed
  adjacent: parser now sets `PreserveDuplicateAttrs` and c14n attribute sort is stable.
- ☑ **6. Reference processing + transforms.** Transform pipeline (`dataObject` = node-set XOR
  octets, explicit kind; implicit Canonical XML 1.0), c14n transforms, base64, enveloped-signature
  (c14n subtree exclusion). *Lands INV-DIGEST-OVER-TRANSFORMED.* XPath/XPath-2/XSLT deferred to
  chunk 18 (`docs/issues/transforms-xpath-xslt.md`).
- ☑ **7. Signing (core).** etree-native `Signer` (+ defaults, cert/key consistency check);
  general `Sign` + `SignEnveloped`/`SignEnveloping`/`SignDetached`; per-reference digest,
  canonicalize + sign; multiple references; RSA/ECDSA/Ed25519. **Signatures independently verified
  with openssl + from-scratch Go.** *Lands INV-SIGNEDINFO-C14N-BEFORE-VERIFY (sign), INV-ECDSA-P1363.*
  Decision: SignedInfo default c14n = **exclusive** (relocation-stable; spec §6 amended).
- ☑ **8. Verification (core).** `Verifier` + strict-secure `Policy` (allow-lists, MinRSABits,
  external-deref off); reference + signature validation (constant-time); cert-chain trust binding
  (never system roots; basic key-usage check); signature-wrapping defenses (duplicate-ID resolved
  with the *same* attr set as the digest; validated-element identity). DSA redeferred to 9;
  traversal-limit filed (later resolved in the hardening pass: `Parse` bounds element depth/count,
  `ErrTraversalLimit`/`WithLimits`). *Lands INV-SIGNEDINFO-C14N-BEFORE-VERIFY (verify), INV-REF-IS-WHAT-APP-READS,
  INV-ALG-ALLOWLIST, INV-KEYINFO-UNTRUSTED.* **Core XML-DSig round-trip complete.** External
  interop vectors (xmlsec/ETSI) pending tool availability.
- ☑ **9. KeyInfo (full).** `KeyValue` (RSA/DSA/EC parse; RSA/EC emit), `X509Data`
  (cert/SKI/IssuerSerial/SubjectName/CRL/X509Digest), `KeyName`, `RetrievalMethod` (parsed, not
  dereferenced). DSA verification wired (folded dsa-verify issue). Verifier `TrustedKeys` pins
  bare KeyValue keys (INV-KEYINFO-UNTRUSTED). **Core XML-DSig feature-complete.**

## XAdES (target: ETSI EN 319 132-1 V1.3.1)

The target is **EN 319 132-1** (the current standard; see `spec/README.md` §2.1). Chunks 10–14
build the qualifying-property **building blocks** (B-B/B-T core + the legacy C/X blocks, §6.4);
chunks 15–16 add the **baseline long-term** blocks (B-LT values, B-LTA archive); chunk 17 adds
baseline verification + the B-B/B-T/B-LT/B-LTA **profiles**. V2 forms (`SigningCertificateV2`, the
V2 timestamps) are the mandated/default EN 319 132 forms — *not* out of scope. The chunk-14
V2-timestamp removal is being reverted (tracked in `docs/issues/`).

- ☑ **10. XAdES core + BES.** `QualifyingProperties`/`SignedProperties`/`SignedSignatureProperties`
  built as a `ds:Object` woven into `SignedInfo` (`Signer.XAdES`); `SignedProperties` reference
  (`Type=…01903#SignedProperties`); `SigningTime`, `SigningCertificateV2` (default; V1 optional,
  ESS `IssuerSerialV2` DER); BES sign + verify (`VerifyXAdES`: Target match, SignedProps covered,
  signing-cert binding, CertDigest allow-listed). *Enforced INV-XADES-SIGNEDPROPS-COVERED,
  INV-XADES-SIGNINGCERT-BINDING.* XSD vendoring still pending (uri.etsi.org returns 403).
- ☑ **11. EPES + SignedDataObjectProperties.** `SignaturePolicyIdentifier` (explicit
  `SignaturePolicyId`+`SigPolicyHash`+`SPURI` / implied); `Verifier.RequireSignaturePolicy`
  matching; `DataObjectFormat`, `CommitmentTypeIndication` with `ObjectReference` resolution.
  All signed (ride INV-XADES-SIGNEDPROPS-COVERED). The data-object *timestamps*
  (`AllDataObjects`/`IndividualDataObjects`) moved to **chunk 12** (need the RFC 3161 TSA client).
- ☑ **12. XAdES-T (+ data-object timestamps).** `TSAClient` interface + `HTTPTSAClient` (RFC 3161
  over HTTP) wiring `digitorus/timestamp` + `digitorus/pkcs7`; `Extend(doc, sig, LevelT, opts)`
  adds the unsigned `SignatureTimeStamp` over the canonicalized `ds:SignatureValue`; signed
  `AllDataObjectsTimeStamp`/`IndividualDataObjectsTimeStamp` built at signing time (`Signer.TSA`).
  `VerifyXAdES` validates every token: CMS signature, imprint (INV-TS-IMPRINT), policy-gated hash,
  TSA chain to `Verifier.TSARoots` with the timeStamping EKU, and signing-cert-valid-at-genTime.
  *Enforced INV-TS-IMPRINT.* The `XAdESTimeStampType` container + imprint engine are generic so X/A
  timestamps collapse onto them.
- ☑ **13. XAdES-C.** `Extend(LevelC, opts)` adds the unsigned `CompleteCertificateRefs`
  (`CertRefs`/`Cert`/`CertDigest`/`IssuerSerial[V2]`) and `CompleteRevocationRefs`
  (`CRLRefs`/`CRLRef` with `CRLIdentifier`; `OCSPRefs`/`OCSPRef` with `OCSPIdentifier`), digesting
  the CA-chain certs, CRLs (`x509.ParseRevocationList`), and OCSP responses
  (`golang.org/x/crypto/ocsp`). Parsed into `XAdESResult.CertificateRefs`/`RevocationRefs`.
  Construction correctness (digest over the right DER) mutation-tested; `OCSPRef`'s optional
  `DigestAlgAndValue` handled. `Attribute*Refs`/`OtherRefs`/ref-vs-value validation → X-L (15).
- ☑ **14. XAdES-X.** `Extend(LevelX, opts)` adds `SigAndRefsTimeStamp` (type 1) / `RefsOnlyTimeStamp`
  (type 2), binding the (unsigned) C references. Imprint per **TS 101 903 §7.5.1.1 / §7.5.2.1**
  (Implicit/not-distributed: canonicalized `ds:SignatureValue` [SigAndRefs only] ++ the covered
  unsigned properties before the timestamp, in document order). Governed by the enforced
  INV-TS-IMPRINT; X requires prior C refs. Imprint matches EN 319 132 §5.1.4 / TS 101 903 §7.5.1.1.
  *Follow-up:* restore the V2 forms (`SigAndRefsTimeStampV2`/`RefsOnlyTimeStampV2`, EN 319 132 — the
  mandated forms) wrongly removed under the prior TS-101-903-only framing.
- ☑ **15. B-LT — validation-data values.** `Extend(LevelLT, {ValidationData})` embeds
  `CertificateValues` (`EncapsulatedX509Certificate`) and `RevocationValues`
  (`CRLValues`/`EncapsulatedCRLValue`, `OCSPValues`/`EncapsulatedOCSPValue`) — the actual DER
  material, EN 319 132-1 §5.4.2/§5.4.3, §5.1.3. Standalone (skips the C/X refs model, the baseline
  collapse). `VerifyXAdES` parses them into `XAdESResult.Embedded{Certificates,CRLs,OCSPs}`,
  rejecting any value that is not DER of its declared type (*enforced INV-XADES-VALUE-WELLFORMED*),
  and runs `validateRefValueConsistency`: where a C ref and an embedded value share an identity
  (cert by IssuerSerial DER; CRL by issuer+number; OCSP by responder+producedAt) their digests must
  agree (*enforced INV-XADES-REF-VALUE-MATCH* — the folded chunk-13 value-match deferral). Historical-
  time path/revocation validation → chunk 17. B-LT embeds caller-supplied material, so
  OCSP/CRL *fetching* helpers are not on its path — they relocate to chunk 17, where revocation
  status is actually checked. Attribute-cert value variants (`AttrAuthoritiesCertValues`,
  `AttributeRevocationValues`, §5.4.4/§5.4.5) ride the same `EncapsulatedPKIDataType` plumbing and
  land with SignerRole/attribute-certificate support.
- ☑ **16. B-LTA — archive timestamps.** `Extend(LevelLTA, {TimeStampValidationData?})` adds a
  `xadesv141:ArchiveTimeStamp` over the whole signature (EN 319 132-1 §5.5.2.3 not-distributed
  imprint: every SignedInfo reference incl. SignedProperties ++ c14n SignedInfo/SignatureValue/
  KeyInfo? ++ each UnsignedSignatureProperties child before the ATS, in doc order ++ each ds:Object
  except the QualifyingProperties one), and an optional `xadesv141:TimeStampValidationData` (§5.5.1,
  reusing the B-LT value plumbing) embedded before it so the ATS covers it. `VerifyXAdES` validates
  each ATS (CMS, imprint, TSA trust) with `beforeElem` = that ATS, so a chain is monotone (each
  covers all preceding properties + archive timestamps); results exposed in doc order. *Governed by
  enforced INV-TS-IMPRINT.* Deferred with concrete triggers: the distributed case (§5.5.2.4,
  explicit-Include) → chunk 19 (countersignatures); RenewedDigestsV2 *generation* (§5.5.3) → blocked
  on signed detached `ds:Manifest` support (a present one is already imprint-covered).
- **17. Baseline verification + the full EN 319 102-1 SVA** *(user-chosen: faithful status-indication
  model — PASSED/FAILED/INDETERMINATE + sub-indications, the §5.3/§5.5/§5.6 processes, a structured
  ValidationReport)*. Decomposed into sub-chunks, each its own commit + review:
  - ☑ **17a. Status model + Basic Signature validation (§5.3).** `Indication`/`SubIndication` +
    `ValidationReport` (§5.1.3); the building blocks Format Checking (§5.2.2), Identification of the
    signing certificate (§5.2.3), Cryptographic verification (§5.2.7), SAV (§5.2.8) composed into the
    §5.3 Basic process over the existing `Verify`; map outcomes to sub-indications (FORMAT_FAILURE,
    HASH_FAILURE, SIG_CRYPTO_FAILURE, SIGNED_DATA_NOT_FOUND, NO_SIGNING_CERTIFICATE_FOUND,
    CRYPTO_CONSTRAINTS_FAILURE_NO_POE).
  - ☑ **17b. X.509 certificate validation (§5.2.6) + revocation (§5.2.5).** 17b.1 (`ca58d9f`): path
    from the KeyInfo∪SigningCertificate∪CertificateValues union, crypto-before-chain (§5.3.4 5(f)),
    OUT_OF_BOUNDS_NO_POE. 17b.2 (`d847fa6`): CRL/OCSP revocation + freshness, REVOKED_NO_POE /
    REVOKED_CA_NO_POE / TRY_LATER, INV-REVOCATION-AUTHENTIC. The chunk-15 ref/value resolution-
    completeness residual was closed as subsumed (chain-validation + binding + X-timestamp imprint +
    authentic revocation cover it; see `validateRefValueConsistency`).
  - ◑ **17c. Validation with Time / LTV (§5.5) + time-stamp validation (§5.4) + POE.** POE from
    SignatureTimeStamps; past/historical-time validation; the §5.5 process. 17c.1 (`200f4f0`):
    time-parameterized `validateChain` / `certRevocationStatus` / `checkChainRevocation`; revocation
    is time-aware. 17c.2: the §5.5 process (`Validate` with `ProcessWithTime`) — best-signature-time from trusted
    SignatureTimeStamps (`bestSignatureTime`), REVOKED_* / TRY_LATER recovery at best-signature-time
    (§5.5.4 step 4)a)/6/7), `ValidationReport.BestSignatureTime`; §5.2.5 freshness corrected to the
    spec's no-lower-bound predicate. The §5.5 steps deferred here (NOT_YET_VALID precision,
    OUT_OF_BOUNDS_NOT_REVOKED recovery, CRYPTO recovery, coherence, delay, SAV-at-best-sig-time) have
    all since landed.
  - ◑ **17d. LTA validation (§5.6) + past-signature-validation (§5.6.2.4) + ArchiveTimeStamp POE chain.**
    the §5.6 process (`Validate` with `ProcessArchival`): a POE set built from TSA-trusted archive timestamps (POE
    extraction §5.6.2.3, validated independently of the expired signing chain), past certificate
    validation (§5.6.2.1) with validation-time sliding (§5.6.2.2, shell model), and past signature
    validation (§5.6.2.4). Recovers an **expired** signing certificate (OUT_OF_BOUNDS_NO_POE → PASSED)
    when proven valid-and-non-revoked while it existed; NOT_YET_VALID / REVOCATION_OUT_OF_BOUNDS_NO_POE
    where applicable. These §5.6 items have all since landed: crypto-constraints sliding, the other
    §5.6.2.4 branches, the multi-archive POE chain, external revocation data, chain model, Evidence
    Records, time-stamp delay.
  - ☑ **17e. Baseline profile conformance (EN 319 132-1 §6.3 Table 2).** `CheckBaseline(sigEl, level)`
    + `DetectBaseline` (`baseline.go`): a table-driven structural conformance checker over Table 2's
    presence/cardinality rules (shall-be-present, shall-not-be-present incl. the forbidden V1 forms and
    v1.3.2 ArchiveTimeStamp, level-dependent forbidding of the refs/X-ts at B-LT/B-LTA, bounded
    cardinalities). `BaselineLevel` presets B-B/B-T/B-LT/B-LTA; `Verifier.RequireBaseline` feeds SAV
    (§5.2.8 → SIG_CONSTRAINTS_FAILURE). The project baseline contract selects embedded values for
    B-LT/B-LTA, so `CertificateValues` and `RevocationValues` are required at those levels; semantic
    validation-material completeness (reqs p/t/x) is verified by the §5.6 SVA. Deep content rules
    (a–cc) are enforced by other steps (SigningCertificateV2 binding) or non-structural.

## Transforms & extras

- ☐ **18. XPath / XPath Filter 2.0 (+ XSLT decision).** XPath 1.0 engine for the two XPath
  transforms; resolve the XSLT foreclosure (implement vs explicit-refuse) per xmldsig-core1 §6.6.5.
- ☑ **19. CounterSignature.** 19.1/19.2 (`476e6e3`): nested `ds:Signature` over the parent
  `ds:SignatureValue` (`Type=…01903#CountersignedSignature`), sign (`Signer.CounterSign`) + verify
  (`VerifyCounterSignature`, element-identity binding). 19.3: the ArchiveTimeStamp **distributed-case**
  imprint (§5.5.2.4) — `archiveTimeStampInput` drives step 5 from the ArchiveTimeStamp's `Include`
  elements when present (Include-driven validation, for interop with non-baseline indirect-incorporation
  signatures); generation stays not-distributed (baseline never distributes, §6.3 NOTE 1).
- ☑ **20. Restore the XAdES-X V2 timestamps.** `SigAndRefsTimeStampV2` / `RefsOnlyTimeStampV2`
  (xadesv141, EN 319 132-1 §A.1.5), `ExtendOptions.XUseV2`, verify-side. The not-distributed (implicit)
  imprint reuses `collectTimestampedProps` with V2 covered lists (V2-ness = the `CompleteCertificateRefsV2`
  names + the v1.4.1 namespace, NOT the Include mechanism — the old issue's framing was wrong; §A.1.5.1.2
  is implicit, same shape as V1). The adjacent non-baseline gaps (extendC V2 ref generation; distributed-case V2 X-timestamps §A.1.5.1.3) were subsequently completed.

## Cross-cutting (each chunk)

- Conformance fixtures under `testdata/`; W3C/xmldsig interop vectors for c14n and core; round-trip
  sign↔verify for every algorithm; differential checks against `xmlsec1`/reference outputs where
  feasible.
- Adversarial review loop per chunk; mutation-test the delta before the fresh-eyes pass.
- Dependency additions (chunk 12) flagged and approved before import.
- No commit without the user's go-ahead.

## Open decisions (surface, don't silently resolve)

1. **XSLT transform** (chunk 18): implement via a vetted engine, or refuse. Default: refuse with an
   explicit error. → issue doc when chunk 6 lands.
2. **TSA endpoint configuration** (chunk 12): caller supplies TSA URL + HTTP client; no default
   TSA. (Decision recorded; not blocking.)
3. **`digitorus/*` dependency approval** (chunk 12): confirm before import; alternative
   `smallstep/pkcs7` noted.
