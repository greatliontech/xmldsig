# Handoff / resume notes

Working state for continuing this build across context windows. The authoritative artifacts are
[`spec/`](spec/) (the contract), [`plan.md`](plan.md) (the chunk checklist), and
[`issues/`](issues/) (tracked deferrals). This file captures the *process* and the conversational
decisions that aren't otherwise written down.

## Where we are

- Goal: full **W3C XML Signature 1.1 + ETSI XAdES (TS 101 903 v1.3.2 + v1.4.1)**, sign *and*
  verify. Pre-v1, `development: true`, trunk-based on `main` (commit per chunk when the user asks).
- **Chunks 1–9 done and committed — core XML-DSig is feature-complete** (all 3 c14n families,
  all 3 packaging types, RSA/ECDSA/Ed25519/DSA-verify, full KeyInfo, sign + verify with `Policy`).
- **Next: chunk 10 (XAdES core + BES)** — see `plan.md` chunks 10–19. The XAdES API architecture
  is decided and written in [`spec/README.md` §5.1](spec/README.md).

## Per-chunk workflow (follow exactly; from the user's global CLAUDE.md)

1. **Issue triage** at chunk start: scan `issues/README.md` for `Lands: N` matching this chunk;
   disposition each (fold/redefer/close) and state it.
2. **Spec-first**: read the governing spec section; state `Spec-first: canonical=…; contract=…;
   mechanism=…; collapse-check=…` before designing.
3. **Project invariants**: derive/state invariants for new domain concepts before coding.
4. Implement; keep `go build`/`go vet`/`gofmt`/`go test ./...` green.
5. **Mutation-test the delta**: `git add -A` to stage (the change-set boundary + checkpoint),
   then break each load-bearing invariant, confirm a *specific* test fails, `git restore <file>`.
   **RE-STAGE (`git add -A`) after any real edit before mutating again** — a `git restore` reverts
   to the staged version, so unstaged fixes are lost (this bit us once in chunk 5).
6. **Adversarial review**: spawn a `general-purpose` subagent with a fresh-eyes prompt (diff
   commands, spec + plan in labeled blocks, what-changed, what's-deferred, specific adversarial
   questions, severity-ordered H/M/L/nit output). Disposition every finding (fixed/filed/disputed).
   Reviews have caught real bugs every chunk — take them seriously.
7. Commit (conventional commit; consult `.semrel.yaml`). Update `plan.md` checkbox.

**Reviewers leak `zzprobe*_test.go` files** despite claiming cleanup — after each review, check
`ls zz*` / `git status --untracked` and delete them, or they break the build.

## Environment / tools

- `xmllint` available → c14n oracle (`--c14n`, `--c14n11`, `--exc-c14n`); used in differential tests.
- `openssl` available → used to externally verify produced signatures (chunk 7).
- **`xmlsec1` NOT installed** → no external XML-DSig sign/verify oracle. External interop vectors
  (xmlsec merlin / ETSI plugtest) are a pending follow-up — pull them in during XAdES chunks.
- Sandbox allows outbound HTTPS (`curl`, WebFetch) — that's how `docs/refs/` specs were vendored.
- `crypto/dsa`, `elliptic.Unmarshal/Marshal` are deprecation-flagged by gopls but are the *correct*
  APIs for XML-DSig's legacy formats; suppressed with `//nolint`. Ignore those warnings.

## Key decisions (the conversational ones, now durable)

- **etree-native**: build the `ds:Signature` in the live tree and canonicalize actual elements —
  do NOT marshal fragments via `encoding/xml` (loses prefixes; forces manual namespace mgmt, the
  trap invopop fell into). The one gap etree leaves (XML §3.3.3 attribute-value normalization) is
  filled by `internal/xmltree.Parse` (a source preprocessor; DTDs rejected by default).
- **SignedInfo default c14n = exclusive** (relocation-stable; what XAdES/SAML use). Spec §6 amended.
- **Verify `Policy`** is strict-secure by default (SHA-2 only, no SHA-1/DSA/HMAC, RSA≥2048, no
  external deref). Trust binding: cert chain to `Roots` (never the system pool) or `TrustedKeys`
  pinning for bare `KeyValue`. No opaque `strict` boolean — use `Policy` + future profiles.
- **XAdES = single-package extension** (see `spec/README.md §5.1`): `Signer.XAdES` config → BES/EPES at
  sign time; `Extend(sig, level)` → T/C/X/X-L/A post-sign; requires a cert; TSA/OCSP behind interfaces.

## Chunk 10 starting tasks

1. Issue triage (no `Lands: 10` entries currently — confirm).
2. **Vendor the ETSI XSDs** into `docs/refs/` (not served as raw files from `uri.etsi.org`; fetch
   from the ETSI deliver portal: `etsi.org/deliver/etsi_ts/101900_101999/101903/…`, or the
   `XAdES01903v132-201601.xsd` / `XAdES01903v141-201601.xsd` revised schemas). `docs/refs/README.md`
   already flags this.
3. Build `QualifyingProperties`/`SignedProperties` model + `SigningTime` + `SigningCertificate(V2)`
   + the `SignedProperties` reference; wire BES sign + verify onto the core `Signer`/`Verifier`.
   Invariants: INV-XADES-SIGNEDPROPS-COVERED, INV-XADES-SIGNINGCERT-BINDING (see `spec/README.md §6`).
- Deps `digitorus/timestamp` + `digitorus/pkcs7` are already pinned in `go.mod` (for chunk 12+).
