# SVA §5.6: LTA process — deferred building-block cases

**Lands: per-item (triggers below); the time-parameterized crypto-constraints blocker has since landed.**

Chunk 17d landed the EN 319 102-1 §5.6 process (`ValidateSignatureLTA`) for the headline recovery: an
expired signing certificate (§5.5 → OUT_OF_BOUNDS_NO_POE) recovers to TOTAL-PASSED via the POE set
built from TSA-trusted archive timestamps (POE extraction §5.6.2.3), past certificate validation
(§5.6.2.1) with validation-time sliding (§5.6.2.2), and past signature validation (§5.6.2.4). Shell
model. The cases below are deferred. Each is **conservative** — its absence leaves an outcome at
INDETERMINATE (or the §5.5 result); none can produce a false TOTAL-PASSED.

## Cryptographic-constraints sliding (§5.6.2.2 step 2d)

`Policy.AlgorithmExpiry` now carries per-algorithm reliability dates, so "reliable at time t" is
expressible (`checkCryptoConstraintsAt`). The **§5.6.2.4 step 4** CRYPTO_CONSTRAINTS_FAILURE_NO_POE
recovery has landed: `ValidateSignatureLTA` recovers to PASSED when a signature-value POE
(`ctx.poe.sig`, e.g. an archive timestamp) places the material before the algorithm's sunset.

The **§5.6.2.2 step 2d** control-time slide has now landed (`slideForCryptoConstraints`,
`signatureAlgorithmURIs`): validation-time sliding slides control-time *backward* to a configured
`Policy.AlgorithmExpiry` sunset when a chain certificate, or its selected revocation data, was signed
with an algorithm no longer reliable at control-time. The slide is monotone-backward (never forward),
consulting the suite URI and the standalone digest URI; an unmapped algorithm contributes no slide
(conservative). **RESOLVED.**

## Other §5.6.2.4 step-3 branches (REVOKED_CA_NO_POE, TRY_LATER-suspended)

`ltaRecoverable` now admits OUT_OF_BOUNDS_NO_POE, OUT_OF_BOUNDS_NOT_REVOKED,
REVOCATION_OUT_OF_BOUNDS_NO_POE and **REVOKED_NO_POE** — the OUT_OF_BOUNDS / REVOCATION_OUT_OF_BOUNDS /
REVOKED step-3 branches all share `pastSignatureValidation`, including the step-3c after-expiry
downgrade to OUT_OF_BOUNDS_NOT_REVOKED. The REVOKED_NO_POE branch is structurally faithful and **safe**
(the step-3 POE guard requires a signature-value POE at or before the slid revocation time, so a
certificate revoked before signing cannot recover — mutation-tested); in this architecture it defers to
§5.5's best-signature-time recovery in practice, because the earliest signature-value POE (`poe.sig`)
is never earlier than §5.5's best-signature-time, and an archived revoking CRL's revocation time is
never after that POE.

**REVOKED_CA_NO_POE** and **suspended TRY_LATER** have now landed (`ltaRecoverable` admits both;
`pastSignatureValidation` has the two branches):

- **REVOKED_CA_NO_POE** recovers via the §5.6.2.4-step-3 REVOKED_CA branch. The step-3a requirement (a
  POE for the leaf's revocation data at/before the CA's revocation time) is **enforced by sliding** in
  the shell model: validation-time sliding slides control to the CA's revocation time, and the leaf step
  selects the leaf's revocation data only if its POE is ≤ control — a CRL forged with the compromised CA
  key after the revocation has no POE that early (mutation-tested, white-box positive + negative). Under
  the chain model an administrative-reason CA revocation does not slide; recovery is then sound because
  those reasons are exactly the ones whose premise is an uncompromised CA key (tested).
- **Suspended TRY_LATER** recovers like REVOKED_NO_POE; the leaf's `revOnHold` status is re-checked so a
  non-fresh TRY_LATER (the distinct step-5 case) is **not** recovered here.

**RESOLVED.** Residual: the §5.6.2.4-**step-5** non-fresh-TRY_LATER recovery (re-run the freshness
checker at the earliest POE) is not implemented — conservative (the §5.5 process already re-checks
freshness at best-signature-time; the step-5 earliest-POE refinement only helps when an archive
timestamp proves the data was fresh relative to an even earlier proven-existence time). See
`sva-56-trylater-freshness.md`.

## Multi-archive-timestamp POE chain (§5.6.3 step 5, §5.6.2.4 applied to timestamps)

Each archive timestamp is validated against TSARoots at its OWN generation time (§5.4), so the process
handles every archive timestamp whose TSA certificate chains to a trusted root and was valid when the
token was generated — including **renewal across TSA-certificate expiry**: a B-LTA re-archived after
its first archive timestamp's TSA certificate has expired still validates that first timestamp at its
(earlier) generation time. `buildLTAContext` also pre-collects every certificate the signature carries
(KeyInfo ∪ CertificateValues ∪ every TimeStampValidationData) and supplies it to each timestamp's TSA
chain build (`verifyTimeStampToken` extraIntermediates), so an older archive timestamp's TSA-chain
certificates may live in a **newer** archive's TimeStampValidationData.

The residual is the genuine POE *chain* for a token whose TSA certificate cannot be validated at its
own generation time and must be recovered by past signature validation of the timestamp token against a
NEWER archive's POE (§5.6.3 step 5c). Such a token is currently skipped (no POE, conservative — never a
false TOTAL-PASSED).

**Finding (why this is NOT a narrow addition): step-5c is largely unreachable under the current
timestamp-validation-time model, and making it meaningful is a model rework, not a small recovery.**
`verifyTimeStampToken` validates the TSA chain at the token's **self-attested genTime** (`CurrentTime:
ts.Time`), does no TSA-cert revocation or signature-algorithm check, and is already supplied every
carried certificate via `allCerts`. So at genTime the TSA cert is valid by construction (a token is
issued within its TSA cert's validity), missing intermediates are already available, and the only
remaining genTime failure is an untrusted root — which past validation cannot recover either. There is
therefore no realistic genTime-validation failure for a newer POE to rescue.

Making step-5c bite requires changing timestamp validation from **lenient** (trust the self-attested
genTime) to **strict** (validate the TSA cert at the token's *proven*-existence time — current time,
lowered by newer timestamps that cover it — and recover via the POE chain when that fails). That is a
broad, high-ripple semantic change: a long-term B-T signature whose TSA certificate has expired by
current time, but which carries **no** archive timestamp, would become INDETERMINATE (its timestamp no
longer trusted at current time) instead of validating off the genTime. It also changes the security
posture (the lenient model trusts that the TSA key was not compromised at the self-attested time; the
strict model bounds the token's existence with POEs instead — defence-in-depth against a compromised
TSA key forging a backdated token). The lenient model is **never a false TOTAL-PASSED for the common
case** and is the established behaviour. **Lands: when the timestamp-validation-time model is reworked
from self-attested-genTime to proven-existence-time (a deliberate, separately-scoped change).**

## Evidence Records (§5.6.3 step 1)

RFC 4998 / RFC 6283 Evidence Records are a CMS/PAdES long-term-preservation mechanism, not an XAdES
property (XAdES uses ArchiveTimeStamp). Out of scope for this XAdES library. **Lands: not applicable to
XAdES** (would only be relevant if CMS/PAdES support were added).

## Chain model (§5.6.2.2 step 2b)

The chain-model **revocation gating** has landed: `Policy.ValidationModel = ChainModel` makes
validation-time sliding (`slidesOnRevocation`) slide on a revocation only for key-compromise/unknown
reasons, not administrative ones (superseded, affiliationChanged, cessationOfOperation,
privilegeWithdrawn). The §5.6.2.1 validation time is "a date from the signer's validity"
(`buildPastChain` already uses `leaf.NotBefore`), serving both models. Shell remains the zero-value
default. The chain model's full **path-validity model** (non-overlapping CA validity windows) is a
distinct, conservatively-handled residual — see `sva-56-chain-model-path.md`. **RESOLVED (gating);
path-validity model split out.**

## SAV-at-best-signature-time (§5.6.3 steps 8-10) — RESOLVED

Step 8 time-stamp delay (`Policy.TimeStampDelay`), step 9 SAV-at-best-signature-time (cryptographic
constraints + baseline, via `applyPostRecoverySAV`), and step 10 current-time crypto re-check are all
applied to a §5.6 recovery. Nothing remains in this section.
