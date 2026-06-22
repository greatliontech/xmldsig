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
- **Chunks 1–16 done and committed.** Core XML-DSig (1–9) + XAdES building blocks: BES/EPES (B-B),
  SignatureTimeStamp (B-T), legacy C (refs) + X (SigAndRefs/RefsOnly), **B-LT values**
  (`Extend(LevelLT)`, `8cddab7`), and **B-LTA archive timestamps** (`Extend(LevelLTA)` →
  `xadesv141:ArchiveTimeStamp` over the whole signature + `TimeStampValidationData`, monotone
  chaining; INV-TS-IMPRINT; commit `71391bc`). All four conformance audits done and fixed.
- **Next: chunk 17 — baseline verification + profiles.** The orchestration chunk that *consumes*
  everything 10–16: cert-path validation from the KeyInfo∪SigningCertificate∪CertificateValues
  union at historical (timestamp) time, revocation status from RevocationValues, ref/value
  resolution completeness (`docs/issues/blt-ref-resolution-completeness.md`), and the
  B-B/B-T/B-LT/B-LTA profile presets. Then 18 XPath, 19 countersig (+ ArchiveTimeStamp distributed
  case, `docs/issues/archivetimestamp-distributed-case.md`).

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

## Chunk 17 starting tasks (baseline verification + profiles)

1. Issue triage: `issues/README.md` — **`xades-x-v2-restore` (Lands 17)** and
   **`blt-ref-resolution-completeness` (Lands 17)** both fire here; disposition (fold) at 17.1.
   `archivetimestamp-distributed-case` is Lands 19, `reneweddigests-v2` is condition-gated — leave.
2. **Spec-first against `../refs/en-319132-1-v131.txt` §6** (Requirements on the signature /
   qualifying properties) and the validation procedures — plus **ETSI EN 319 102-1** (the signature
   validation procedures; NOT yet vendored — vendor it from the ETSI deliver portal first, like the
   others). This is the chunk where the parsed-but-not-yet-consumed material gets *used*:
   `XAdESResult.Embedded{Certificates,CRLs,OCSPs}`, `CertificateRefs`/`RevocationRefs`,
   `TimeStampValidationData`, the timestamp `TimeStampInfo`s.
3. Build the validation orchestration: cert path from KeyInfo∪SigningCertificate∪CertificateValues
   at the historical (timestamp) time; revocation status from RevocationValues; ref/value resolution
   completeness (close `blt-ref-resolution-completeness`); then the **B-B/B-T/B-LT/B-LTA profile
   presets** (a `Profile`/`Policy` config selecting which obligations are required per level).
4. This is mostly an *orchestration/policy* chunk over existing parsers — watch for scope: profiles
   are presets over the already-enforced invariants, not new crypto.
- Deps already wired: `digitorus/timestamp`+`pkcs7`, `golang.org/x/crypto/ocsp`.
