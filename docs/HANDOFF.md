# Handoff / resume notes

Working state for continuing this build across context windows. The authoritative artifacts are
[`spec/README.md`](spec/README.md) (the engineering contract: invariants, deps, API, version
decision), [`spec/security.md`](spec/security.md) (threat model), [`../refs/`](../refs/) (**the
vendored standards — code is audited against these directly**), [`plan.md`](plan.md) (the chunk
checklist), and [`issues/`](issues/) (tracked deferrals). This file captures the *process* and the
conversational decisions not otherwise written down.

## Where we are

- Goal: **W3C XML Signature 1.1 + ETSI XAdES**, sign *and* verify. Pre-v1, `development: true`,
  trunk-based on `main` (commit per chunk when the user asks).
- **TARGET STANDARD (re-targeted this session): ETSI EN 319 132-1 V1.3.1** — the *current*
  eIDAS-referenced XAdES standard (vendored `../refs/en-319132-1-v131.txt`). It **supersedes**
  TS 101 903 (kept as `../refs/ts-101903-v142.txt`, the legacy/building-block reference) but reuses
  the same XML namespaces. EN 319 132 mandates the **V2** forms (`SigningCertificateV2` etc.) and
  defines the **baseline** levels B-B / B-T / B-LT / B-LTA. See `spec/README.md` §2.1 for the full
  lineage + the baseline↔legacy mapping.
- **Chunks 1–16 done.** Core XML-DSig (1–9) + XAdES building blocks through **B-LTA** archive
  timestamps (`Extend(LevelLTA)`, `71391bc`). All four conformance audits done and fixed.
- **Chunk 17 — full EN 319 102-1 SVA, IN PROGRESS.** User chose the *faithful* model (status
  taxonomy PASSED/FAILED/INDETERMINATE + sub-indications + ValidationReport + the §5.3/§5.5/§5.6
  processes), decomposed into 17a–e (see `plan.md`). **17a done** (`a5f16ba`): status model
  (`validation.go`) + the §5.3 Basic Signature validation process (`Validate` with `ProcessBasic`)
  over the existing verify path, mapping outcomes to sub-indications. EN 319 102-1 V1.4.1 vendored at
  `docs/refs/en-319102-1-v141.txt`.
- **17b — X.509 validation (§5.2.6) + revocation (§5.2.5).**
  - **17b.1 done** (`ca58d9f`): split `resolveKey` → `extractSigningKey` + `validateChain`; `verify`
    runs crypto BEFORE chain (fixes M2 §5.3.4 step-5(f)); `CertificateValues` union into chain
    building; `OutOfBoundsNoPOE` (gated on the signing leaf).
  - **17b.2 done** (`d847fa6`): CRL+OCSP revocation (`revocation.go`) + §5.2.5 freshness; sub-indications
    REVOKED_NO_POE / REVOKED_CA_NO_POE / TRY_LATER; **INV-REVOCATION-AUTHENTIC** (CheckSignatureFrom /
    ocsp ParseResponse-with-issuer + delegated-responder OCSPSigning EKU). `Verifier.{CRLs,
    OCSPResponses,RequireRevocation}`. Default lenient (known revocation fails; absent/stale tolerated).
  - 17b.3 decision (done): `blt-ref-resolution-completeness` **closed as subsumed** — the
    drop-the-ref/substitute-value residual is covered by chain-validation-via-union (17b.1) +
    SigningCertificate binding + X-timestamp imprint (chunk 14) + authentic revocation (17b.2);
    rationale promoted into `validateRefValueConsistency`'s doc-comment.
- **17c done** (Time/LTV §5.5 + POE): 17c.1 (`200f4f0`) time-parameterized the chain/revocation
  checks; 17c.2 (`50728eb`) landed the §5.5 process (`Validate` with `ProcessWithTime` — best-signature-time
  recovery of REVOKED_*/TRY_LATER). The deferred §5.5 sub-steps have all since landed.
- **17d done** (LTA §5.6): the §5.6 process (`Validate` with `ProcessArchival`, `lta.go`) — POE set from TSA-trusted archive
  timestamps (POE extraction §5.6.2.3), past certificate validation (§5.6.2.1) + validation-time
  sliding (§5.6.2.2 shell model), past signature validation (§5.6.2.4). Recovers an EXPIRED signing
  cert (OUT_OF_BOUNDS_NO_POE → PASSED) via the archive-timestamp POE chain + historical revocation;
  REVOCATION_OUT_OF_BOUNDS_NO_POE / NOT_YET_VALID where applicable. These §5.6 cases have all since landed. Timestamps validated independently of the (expired) signing chain.
- **17e done** (Table 2 baseline conformance): `CheckBaseline`/`DetectBaseline` (`baseline.go`) +
  `BaselineLevel` presets + `Verifier.RequireBaseline` feeding SAV. Structural Table 2 checker;
  B-LT material completeness stays semantic (§5.6). Note: the signer omits `SigningTime` by default —
  a baseline-conformant signature must set `XAdESProperties.SigningTime` (the checker flags its absence).
- **18 DEFERRED** (XPath / XPath Filter 2.0 transforms): user chose the vetted-library approach, but
  antchfx/xpath v1.3.6 lacks the xmldsig `here()` function + custom-function registration; the dep was
  backed out and XPath stays fail-closed (`ErrUnsupportedTransform`). Re-defer in `transforms-xpath-xslt.md`.
- **19 done** (CounterSignature): 19.1/19.2 (`476e6e3`) sign+verify (`Signer.CounterSign`,
  `VerifyCounterSignature` with element-identity binding, `counter_signature.go`); 19.3 (`ff81c3d`)
  §5.5.2.4 distributed ArchiveTimeStamp (Include-driven validation in `archiveTimeStampInput`).
- **20 done** (restore XAdES-X **V2** timestamps): `SigAndRefsTimeStampV2` / `RefsOnlyTimeStampV2`
  (xadesv141 §A.1.5, not-distributed/implicit), `ExtendOptions.UseV2`, verify-side. The V2-ness is the
  covered-property names (`CompleteCertificateRefsV2`) + the v1.4.1 namespace — NOT the Include
  mechanism (the old issue's framing was wrong). Adjacent V2 C/X gaps (extendC V2 ref generation; distributed-case V2 X-timestamps) were subsequently resolved.
- **SVA refinement sweep IN PROGRESS** (finishing all open issues). Landed this sweep:
  - bounded tree traversal hardening (`Parse` depth/node bounds, `WithLimits`/`ErrTraversalLimit`);
  - DTD-attributes disposition (won't-implement-by-design, recorded in `AllowDTD`);
  - XAdES-C/X V2 ref generation (`ExtendOptions.UseV2` → CompleteCertificateRefsV2) + distributed V2
    X-timestamps;
  - §5.2.6 ordering: OUT_OF_BOUNDS_NOT_REVOKED / REVOCATION_OUT_OF_BOUNDS_NO_POE production
    (`refineExpiredLeaf`) + §5.6.2.4 step-3 recovery (incl. step-3c after-expiry downgrade) +
    ErrSignedDataNotFound scoping (ErrReferenceProcessing → FORMAT_FAILURE);
  - §5.5 step-4)d) recovery of OUT_OF_BOUNDS_NOT_REVOKED;
  - time-parameterized cryptographic constraints (`Policy.AlgorithmExpiry`, `checkCryptoConstraintsAt`)
    + §5.5 step-4)c / §5.6.2.4 step-4 CRYPTO recovery;
  - baseline-on-recovery SAV (`applyBaselineSAV`) and XAdES-element-invariants-on-recovery
    (`checkXAdESStructure` run on the chain-failure path) — two recovery-path SAV gaps closed;
  - §5.5 step-4)d) recovery of OUT_OF_BOUNDS_NOT_REVOKED; time-stamp delay (`Policy.TimeStampDelay`,
    §5.5 step 5 / §5.6 step 8, `applyPostRecoverySAV`); timestamp coherence (TIMESTAMP_ORDER_FAILURE,
    §5.5 step 4)e);
  - §5.6: verifier-supplied revocation in the POE set; REVOKED_NO_POE step-3 branch (guard-safe);
    multi-archive — TSA chains build from accumulated validation data (`verifyTimeStampToken`
    extraIntermediates);
  - **signed detached `ds:Manifest` generation** (`Request.Manifests`/`ManifestSpec`) + **RenewedDigestsV2
    generation** (`ExtendOptions.RenewManifestDigests`, §5.5.3).
- **§5.6 recovery refinements landed this session** (each: spec-first + invariants + mutation-tested +
  fresh-eyes adversarial review + commit):
  - `aed90d8` **§5.6.2.2 step-2d crypto-constraints slide** (`slideForCryptoConstraints`,
    `signatureAlgorithmURIs`): a chain cert / its revocation data signed past a `Policy.AlgorithmExpiry`
    sunset slides control-time back to the sunset (monotone-backward).
  - `55bc64c` **§5.6.2.2 step-2b chain validity model** (`Policy.ValidationModel`, `slidesOnRevocation`):
    the chain model slides on revocation only for keyCompromise/unknown reasons. Shell is the default.
  - `a1d48e9` **§5.6.2.4 REVOKED_CA_NO_POE + suspended TRY_LATER recovery**: the step-3a CA-revocation-POE
    requirement is enforced by sliding (the reviewer could not construct a false PASS).
  - `45d5810` **indirect CRLs** (`crl_indirect.go`, RFC 5280 §5.2.5/§5.3.3): fail-safe (only adds
    revocations, never masks), wired into BOTH the Basic check and the §5.6 slide.
  - **§5.5 NOT_YET_VALID precision** (`ErrTimestampBeforeIssuance` → FAILED/NOT_YET_VALID, gated on TSA
    trust): a backdated SignatureTimeStamp now yields the definitive verdict. With this, **sva-55 is
    fully resolved and deleted** (its other item — the post-recovery baseline SAV re-run — was already
    covered by `applyPostRecoverySAV`, `TestBaselineSAVEnforcedOnRecovery`).
- **All sva-56 §5.6 items have landed**, including the headline **§5.6.3-step-5c** multi-archive
  timestamp-token past-validation: `buildLTAContext` now validates each timestamp's TSA chain at CURRENT
  time (§5.4 = §5.3 Basic) and recovers an expired-TSA archive timestamp via a later trusted covering
  archive's POE (fixed-point), reviewed with no false-PASS. `verifyTimeStampToken` was split into
  `parseTimeStampToken` + `validateTSAChain`. `sva-56-lta-refinements.md` is resolved and deleted; the
  rationale lives in the code (`buildLTAContext`, `validateTSAChain`) and tests
  (`TestLTAStep5c*`, `TestLTAExpiredTSANotRecoveredWithoutPOE`).
- **Chain-model path validity (§5.6.2.1)** landed: `buildPastChainModel` (`lta.go`) validates each CA at
  the time it ISSUED the subordinate, accepting non-overlapping CA validity windows, and FAILS SAFE
  (conservative no-chain) for any cert carrying a constraint it does not enforce (name/policy constraints,
  unhandled critical extensions — `chainModelSafe`/`unenforcedConstraintOIDs`). The H1 review finding
  (policy-constraint extensions Go parses but the validator ignored) was fixed in-place before commit.
- **Remaining open** (per `issues/`): only `transforms-xpath-xslt` (XPath / XPath Filter 2.0,
  user-deferred). All SVA refinement issues are resolved.
- **Review status:** the four §5.6 refinements above each got a dedicated fresh-eyes adversarial pass.
  The EARLIER sweep changes (recovery-path SAV fixes, element-invariants, delay/coherence, §5.6
  REVOKED/external-rev/multi-archive, Manifest + RenewedDigestsV2) had thorough self-review + mutation
  tests but NOT a separate fresh-eyes pass — a consolidated review of those remains advisable.
- The full EN 319 102-1 SVA (§5.3/§5.5/§5.6) + EN 319 132-1 Table 2 conformance (17a-17e) +
  countersignatures (19) are landed.

## Spec / docs structure (changed this session)

- The hand-written **paraphrase** specs (`spec/canonicalization.md`, `core-signature.md`,
  `xades.md`) were **DELETED** — they drifted and mislabeled XAdES properties. Code now cites the
  real standard + clause directly. Do NOT recreate paraphrases; audit against `../refs/`.
- `spec/README.md` keeps the engineering contract (INV-* invariants §6, deps §3, API §5 + the XAdES
  API architecture §5.1, version decision §2.1). `spec/security.md` keeps the threat model.
- All 14 governing standards are vendored in `../refs/` (see `../refs/README.md`): xmldsig-core1,
  the 3 C14N RECs, XML 1.0, XPath 1.0, XPath Filter 2.0, EN 319 132-1, TS 101 903, RFC
  3161/5816/5035/6960. ETSI texts were `pdftotext -layout` of the deliver-portal PDFs.

## Per-chunk workflow (follow exactly; from the user's global CLAUDE.md)

1. **Issue triage** at chunk start: scan `issues/README.md` for `Lands: N` matching this chunk;
   disposition each (fold/redefer/close) and state it.
2. **Spec-first**: read the governing clause **in `../refs/` (the real standard)**; state
   `Spec-first: canonical=…; contract=…; mechanism=…; collapse-check=…` before designing.
3. **Project invariants**: derive/state invariants for new domain concepts before coding.
4. Implement; keep `go build`/`go vet`/`gofmt`/`go test ./...` green.
5. **Mutation-test the delta**: `git add -A` to stage, break each load-bearing invariant, confirm a
   *specific* test fails, `git restore <file>`. **RE-STAGE after any real edit before mutating
   again** — `git restore` reverts to the staged version (this bit us in chunk 5).
6. **Adversarial / conformance review**: spawn `general-purpose` subagent(s) with a fresh-eyes
   prompt — for XAdES/c14n/timestamp work, point the auditor at the vendored `../refs/` standard and
   have it check conformance + report cite locations. Disposition every finding. Reviews/audits have
   caught real bugs EVERY chunk (incl. a signature-breaking c14n H and a TSA-EKU bypass this session).
7. Commit (conventional commit; consult `.semrel.yaml`). Update `plan.md` checkbox.

**Subagents leak probe files** (`zzprobe*_test.go`, `zzaudit*`, `aareview*`) despite claiming
cleanup — after each one, `ls *.go | grep -iE 'zz|probe|aareview'` + `git status` and delete them
or the build breaks. (Diagnostics sometimes show stale phantom entries — verify on disk.)

## Environment / tools

- `xmllint` → c14n differential oracle (`--c14n`/`--c14n11`/`--exc-c14n`, `c14n_differential_test.go`,
  `internal/c14n/exclusive_xmllint_test.go`). `openssl` → cross-implementation **signature** interop
  (`TestSignatureInteropOpenSSL`: an independent crypto stack verifies the library's SignatureValue
  over its own canonical SignedInfo, across RSA-PKCS1/PSS, ECDSA P1363, Ed25519 — covers the
  P1363/PSS-param interop traps). `pdftotext` → how the ETSI PDFs were vendored. **`xmlsec1` NOT
  installed and not installable here** (no root/apt): a full XML-DSig-stack differential
  (xmlsec1/EU-DSS round-trip) and ETSI conformance / W3C interop golden vectors remain a CI/follow-up
  — the dev sandbox covers c14n bytes (xmllint) + signature encoding (openssl), not the full structure.
- Sandbox allows outbound HTTPS (`curl`). ETSI **deliver portal** works
  (`www.etsi.org/deliver/...`); the `uri.etsi.org` namespace URLs 403.
- `crypto/dsa`, `elliptic.Unmarshal/Marshal` are deprecation-flagged but are the correct legacy
  APIs (suppressed with `//nolint`). Ignore.

## Key decisions (durable)

- **etree-native**: build/canonicalize in the live tree; never marshal fragments via `encoding/xml`.
- **Documents MUST be parsed with the public `Parse`/`ParseString`** (new this session, `parse.go`):
  it applies XML §2.11 line-ending + §3.3.3 attribute normalization + dup-attr preservation + DTD
  rejection. A plain `etree` parse canonicalizes WRONG (the bug that was hiding: `internal/xmltree`
  was never wired in). Library test helpers (`parseDoc`/`mustParse`) route through it.
- **SignedInfo default c14n = exclusive** (relocation-stable).
- **Verify `Policy`** strict-secure by default (SHA-2 only, no SHA-1/DSA/HMAC, RSA≥2048, no external
  deref). Trust: cert chain to `Roots` (never system pool) or `TrustedKeys` pinning for bare
  `KeyValue`. TSA trust via `Verifier.TSARoots` (requires sole+critical timeStamping EKU).
- **XAdES = single-package extension** (`spec/README.md` §5.1): `Signer.XAdES` → B-B/B-T signed
  props at sign time; `Extend(doc, sig, level, opts)` → unsigned props post-sign. V2 forms are the
  mandated/default EN 319 132 forms. TSA/OCSP behind interfaces (`TSAClient`).

## This session (audit + re-target) — what landed

Commits `192b2f4`→`25792ab`: (1) re-target to EN 319 132-1 + vendor all 14 specs + delete
paraphrases; (2) fix C14N **H** (comment/PI line endings not normalized — wired in `Parse`);
(3) fix RFC 3161 TSA-EKU (sole+critical) + XAdES `referencedData="true"`; (4) fix C14N 1.1
`xml:base` uniform modified join; (5) retarget ~37 code-comment cites to the real standards. Core
XML-DSig audit was clean. The V2 X-timestamps removed in chunk 14 were restored in chunk 20 (per
EN 319 132 §A.1.5); residual non-baseline C/X V2 work (V2 ref generation, distributed V2 X-timestamps) was subsequently completed.

## Next: 17e (Table 2 baseline profile conformance)

The SVA processes (§5.3 Basic / §5.5 Time-LTV / §5.6 LTA) are landed (17a-17d). 17e is the EN 319
132-1 §6.3 Table 2 conformance checker: per-level present/absent/conditioned property rules feeding
SAV, plus the B-B / B-T / B-LT / B-LTA presets. Then 18 XPath; 19 countersig; 20 V2 X-timestamps.

**Key design facts from 17d (LTA §5.6 — carry forward):**
- **The POE chain is built independently of the signing chain.** `buildLTAContext` (`lta.go`) validates
  the SignatureTimeStamps + ArchiveTimeStamps against `TSARoots` at each token's own genTime, walking
  the USP in document order, and extracts POEs (§5.6.2.3): every embedded object gets a current-time
  POE (§5.6.3 step 2), then each archive timestamp lowers the POE of everything *before* it (the `seen`
  set) to its genTime. This is essential because `VerifyXAdES` fails hard on the expired chain BEFORE
  reaching archive-timestamp validation, so `res` is nil for the OUT_OF_BOUNDS case.
- **Validation-time sliding (§5.6.2.2)** is shell-model: `slideControlTime` starts control=now and
  slides backward on a revocation (→ revocation time) or a stale-but-good freshest instance (→ its
  thisUpdate). Revocation data is selected only if authenticated + in-scope + issued before control +
  with a POE ≤ control (`selectRevocationForSliding`). `min(control,…)` enforces monotonic backward.
- **Past signature validation (§5.6.2.4)** runs step 2 (past-cert-validation) first, HOLDS step-1
  `sig_cert_revocation_poe-status` (PASSED-equiv `NoSubIndication` / `RevocationOutOfBoundsNoPOE`) as an
  internal value, then step 3 (3a NOT_YET_VALID pre-empts) and step 7 returns the held status. Recovery
  to PASSED ⟺ issuer-reliable + sig-value POE ≤ validationTime + best-sig-time within leaf validity.
- **The §5.6 recovery is broader than B-LTA**: a B-LT signature (sig-timestamp + authenticated
  embedded revocation, no archive timestamp) already recovers an expired-but-not-revoked cert — the
  current-time POE on the revocation data + CRL monotonicity make it sound. The archive value-POE
  becomes load-bearing for the multi-cert case (e.g. recovering THROUGH an expired intermediate via its
  archive-timestamp POE — see `TestLTARecoversThroughExpiredIntermediate`).
- The §5.6 cases deferred at 17d have all since landed: crypto-constraints sliding, the
  non-OUT_OF_BOUNDS §5.6.2.4 branches, the multi-archive-timestamp POE *chain* (an archive timestamp
  whose own TSA cert expired, recovered by a newer one), external revocation data in the LTA POE set,
  chain model, Evidence Records (n/a to XAdES), time-stamp delay. All conservative (never a false PASS).

**Key design facts from 17c.2 (carry forward):**
- The "`res` is nil when the chain fails" worry was moot for the *recoverable* cases: REVOKED_*/
  TRY_LATER are produced only after `VerifyXAdES` SUCCEEDED (revocation is checked after success), so
  `rep.XAdES` is non-nil and carries the chain + embedded revocation data. `bestSignatureTime` still
  validates the SignatureTimeStamps **independently** (chain-free) so it generalizes.
- **The freshness caveat in the old plan was WRONG.** §5.5.4 step 6 re-runs the §5.2.5 freshness
  checker AT best-signature-time (not current time). §5.2.5 step 2 (`issuanceTime > validationTime −
  maxFreshness`, default maxFreshness = nextUpdate − thisUpdate) reduces to `validationTime <
  nextUpdate` with NO lower bound — so a single `validationTime` serves both revocation-effective and
  freshness; no separate `freshnessTime` param. The 17c.1 `now.Before(thisUpdate)` guard was a spec
  deviation and was removed.
- **NOT_YET_VALID / OUT_OF_BOUNDS recovery are upstream-shadowed:** `verifyTimeStamps` enforces Annex
  G.2.2 (every SignatureTimeStamp within the signing cert's validity) as a hard VerifyXAdES failure,
  so a before-NotBefore timestamp surfaces as SIG_CONSTRAINTS_FAILURE (non-recoverable) and best-sig-
  time is provably within [NotBefore, NotAfter] on the recovery path → recovery to PASSED needs no
  validity-window re-check. Producing the precise FAILED/NOT_YET_VALID + OUT_OF_BOUNDS_NOT_REVOKED
  needs separating §5.3 from §5.5 timestamp processing — filed.
- The §5.5 sub-steps deferred at 17c have ALL since landed (NOT_YET_
  VALID precision, OUT_OF_BOUNDS_NOT_REVOKED, CRYPTO recovery, timestamp coherence (step 4e), time-stamp
  delay (step 5),
  SAV-at-best-sig-time (steps 8-10). All conservative (never a false PASS).

**17e — Table 2 conformance** (read EN 319 132-1 §6.3 + Table 2): a per-baseline-level conformance
checker (which properties MUST be present / absent / conditioned at B-B/B-T/B-LT/B-LTA) feeding SAV,
exposed as presets. The §5.2.6 ordering refinement (OUT_OF_BOUNDS_NOT_REVOKED /
REVOCATION_OUT_OF_BOUNDS_NO_POE production, `refineExpiredLeaf`) has landed; time-parameterized crypto
constraints were the cross-cutting blocker for the crypto recoveries (since landed; the remaining filed
SVA refinements are filed per-item in issues/).
- Deps already wired: `digitorus/timestamp`+`pkcs7`, `golang.org/x/crypto/ocsp`.
