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
  (`validation.go`) + `ValidateSignature` = the §5.3 Basic Signature validation process over the
  existing verify path, mapping outcomes to sub-indications. EN 319 102-1 V1.4.1 vendored at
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
  checks; 17c.2 (`50728eb`) landed `ValidateSignatureLTV` (the §5.5 process — best-signature-time
  recovery of REVOKED_*/TRY_LATER). Deferred §5.5 sub-steps in `sva-55-time-process-refinements.md`.
- **Next: 17d** (LTA §5.6 — past-signature-validation + ArchiveTimeStamp POE chain), then 17e (Table 2
  profiles); 18 XPath; 19 countersig; 20 V2 X-timestamps. See the "Next: 17d" section below for the
  carry-forward design facts.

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

- `xmllint` → c14n differential oracle (`--c14n`/`--c14n11`/`--exc-c14n`). `openssl` → external sig
  verification. `pdftotext` → how the ETSI PDFs were vendored. **`xmlsec1` NOT installed** (no
  external XML-DSig oracle; ETSI/xmlsec interop vectors are a pending follow-up).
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
XML-DSig audit was clean. **Follow-up filed:** `issues/xades-x-v2-restore.md` — the V2 timestamps
removed in chunk 14 must be restored (they ARE in EN 319 132; re-derive the V2 imprint from §5.1.4,
don't blindly resurrect the chunk-14 draft which used the wrong imprint).

## Next: 17d (LTA §5.6 — ArchiveTimeStamp POE chain + past-signature-validation)

17b.* done; **17c.1 done** (`200f4f0`): time-parameterized `validateChain`/`certRevocationStatus`/
`checkChainRevocation`; revocation is time-aware. **17c.2 done** (`50728eb`): `ValidateSignatureLTV` =
the §5.5 "Signatures with Time / LTV" process (`validation.go`). REVOKED_NO_POE / REVOKED_CA_NO_POE /
TRY_LATER recover to TOTAL-PASSED at best-signature-time (§5.5.4 step 4)a) / 6 / 7);
`ValidationReport.BestSignatureTime`; `isFresh` corrected to the §5.2.5 no-lower-bound predicate.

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
- Deferred §5.5 sub-steps filed in `issues/sva-55-time-process-refinements.md` (Lands 17d): NOT_YET_
  VALID precision, OUT_OF_BOUNDS_NOT_REVOKED (needs §5.2.6 reorder), CRYPTO recovery (needs time-
  parameterized Policy crypto constraints), timestamp coherence (step 4e), time-stamp delay (step 5),
  SAV-at-best-sig-time (steps 8-10). All conservative (never a false PASS).

**17d — LTA §5.6** (read `../refs/en-319102-1-v141.txt` §5.6, ~3873+): the past-signature-validation
(§5.6.2.4) + POE-extraction (§5.6.2.3) building blocks over the ArchiveTimeStamp chain (already parsed
+ imprint-verified in chunk 17/B-LTA, `out.ArchiveTimeStamps`). This is where an EXPIRED signing cert
(OUT_OF_BOUNDS_NO_POE) finally recovers via historical revocation data + a chain of archive-timestamp
POEs — the §5.5 process deliberately does not (NOTE 9). Also resolve the §5.2.6 reorder that produces
OUT_OF_BOUNDS_NOT_REVOKED (`sva-x509-ordering-and-subindications.md`, redeferred 17c→17d) so §5.5 step
4)d) becomes reachable. Then 17e (Table 2 profiles); 18 XPath; 19 countersig; 20 V2 X-timestamps.
- Deps already wired: `digitorus/timestamp`+`pkcs7`, `golang.org/x/crypto/ocsp`.
