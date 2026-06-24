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

The REMAINING item is the **§5.6.2.2 step 2d** control-time slide: validation-time sliding does not
yet slide control-time *backward* on a cryptographic-constraints failure encountered mid-slide (it
slides on revocation/expiry only). This matters only for a chain certificate whose own signature uses
a now-weak algorithm — distinct from the signing-certificate-chain crypto already covered. **Lands:
§5.6.2.2 crypto-slide pass.**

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

The REMAINING continue cases return the §5.5 result unchanged:

- **REVOKED_CA_NO_POE** (an intermediate CA revoked) needs the §5.6.2.4-step-3 CA-revocation-POE check
  — that a POE places the leaf's revocation data *before* the CA's revocation, so the leaf status was
  not asserted by a post-revocation (potentially compromised) CA. Adding it naively to the shared
  branch WOULD risk a false PASS, so it stays conservatively unrecovered (INDETERMINATE) until that
  check is implemented.
- **TRY_LATER (suspended)** — the on-hold suspension-time nuance.

**Lands: §5.6 REVOKED_CA / suspension pass.**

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
own generation time (revoked TSA, or unbuildable chain) and must be recovered by past signature
validation of the timestamp token against a NEWER archive's POE (§5.6.3 step 5c). Such a token is
currently skipped (no POE, conservative — never a false TOTAL-PASSED). **Lands: §5.6.3-step-5c
timestamp-token past-validation pass.**

## Evidence Records (§5.6.3 step 1)

RFC 4998 / RFC 6283 Evidence Records are a CMS/PAdES long-term-preservation mechanism, not an XAdES
property (XAdES uses ArchiveTimeStamp). Out of scope for this XAdES library. **Lands: not applicable to
XAdES** (would only be relevant if CMS/PAdES support were added).

## Chain model (§5.6.2.2 step 2b)

Validation-time sliding implements the shell model (the XAdES / `DefaultPolicy` default). The chain
model (slide on revocation only for key-compromise/unknown reasons; validate at a date in the signer
certificate's validity) is not implemented. **Lands: when a validation policy selecting the chain
model is added.**

## Time-stamp delay (§5.6.3 step 8) and SAV-at-best-signature-time (steps 9-10)

Step 9's SAV-at-best-signature-time and step 10's current-time crypto re-check are realized for their
time-dependent component (the cryptographic constraints) via `Policy.AlgorithmExpiry` — applied at
current time by the Basic process and at the POE / best-signature-time by the §5.6.2.4-step-4 recovery.
The residual non-crypto SAV re-run (the baseline re-check skipped on a recovery) is tracked in
`sva-55-time-process-refinements.md`. No time-stamp-delay constraint exists in the policy model.
**Lands: when validation constraints carry a time-stamp-delay policy** (the crypto re-checks have
landed).
