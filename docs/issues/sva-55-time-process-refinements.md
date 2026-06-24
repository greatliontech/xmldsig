# SVA §5.5: Signatures-with-Time process — deferred sub-steps

**Lands: when time-parameterized cryptographic constraints land in Policy** (per-item triggers below)

> **Redeferred at 17d.1** (was `Lands: 17d`). 17d landed the §5.6 OUT_OF_BOUNDS_NO_POE recovery and,
> within §5.6.2.4, the NOT_YET_VALID branch (best-signature-time before the cert's notBefore). The §5.5
> NOT_YET_VALID *precision* item below remains shadowed by VerifyXAdES's Annex G.2.2 check; the CRYPTO
> recovery, timestamp coherence, time-stamp delay, and OUT_OF_BOUNDS_NOT_REVOKED items are gated on the
> time-parameterized-crypto-constraints / §5.2.6-ordering work, not 17d. The cross-references to §5.6
> appear in `sva-56-lta-refinements.md`.

Chunk 17c.2 landed the EN 319 102-1 §5.5 *Validation process for Signatures with Time and Signatures
with Long-Term Validation Material* as `ValidateSignatureLTV`: best-signature-time from the trusted
SignatureTimeStamp tokens (§5.5.4 steps 1, 3), and recovery of INDETERMINATE/REVOKED_NO_POE,
REVOKED_CA_NO_POE and TRY_LATER to TOTAL-PASSED when the signing is proven to predate the revocation /
suspension (step 4)a), steps 6/7). The remaining §5.5.4 steps are deferred below. Every one is
**conservative** — its absence can only leave an outcome at INDETERMINATE (or, where noted, surface a
slightly less-specific sub-indication); none can produce a false TOTAL-PASSED.

## NOT_YET_VALID precision (step 4)a)i, step 4)b))

§5.5.4 returns FAILED/NOT_YET_VALID when best-signature-time is before the signing certificate's
issuance date (a signature proven to predate its own certificate is forged/backdated). Today such a
signature is rejected one layer up: `VerifyXAdES` enforces EN 319 132-1 Annex G.2.2 (every
SignatureTimeStamp must fall within the signing certificate's validity), so a before-NotBefore
timestamp fails the Basic process as INDETERMINATE/SIG_CONSTRAINTS_FAILURE and never reaches §5.5
step 4. The outcome is therefore non-PASS but less precise (INDETERMINATE vs the spec's FAILED).

**Lands: when the §5.3 Basic process is separated from §5.5 SignatureTimeStamp processing** — i.e.
when `verifyTimeStamps`' Annex-G.2.2 timestamp-within-validity check moves out of the Basic building
block and into the §5.5 process, where step 4 can then issue FAILED/NOT_YET_VALID itself. Add the
`NotYetValid` sub-indication then.

## OUT_OF_BOUNDS_NOT_REVOKED production + recovery (step 4)b, step 4)d)

§5.5 recovers an *expired-but-confirmed-not-revoked* certificate (OUT_OF_BOUNDS_NOT_REVOKED) when
best-signature-time falls within the validity window (step 4)d). It does **not** recover a bare
expiry without revocation confirmation (OUT_OF_BOUNDS_NO_POE, step 4)b) — that needs the §5.6 LTA
process. The Basic process (§5.2.6) does not yet *produce* OUT_OF_BOUNDS_NOT_REVOKED: it maps every
signing-leaf expiry to OUT_OF_BOUNDS_NO_POE (`classifyValidation`, `x509.Expired`). The §5.2.6
production of OUT_OF_BOUNDS_NOT_REVOKED — the `OutOfBoundsNotRevoked` sub-indication and the
revocation-before-validity ordering (`refineExpiredLeaf`) — has since landed, so the Basic process now
distinguishes "expired but a fresh good revocation status exists". The remaining item is the §5.5
process's step-4)d) recovery: when `ValidateSignatureLTV` sees OUT_OF_BOUNDS_NOT_REVOKED and
best-signature-time is within the leaf's validity, recover to PASSED (today only the §5.6 process
recovers it, via `ltaRecoverable`).

**Lands: §5.5 step-4)d) recovery pass** (the §5.2.6 production it depended on has landed).

## CRYPTO_CONSTRAINTS_FAILURE_NO_POE recovery (step 4)c)

§5.5 recovers a disallowed-algorithm signature when the algorithm was still considered reliable at
best-signature-time. The `Policy` allow-list is a boolean set with no per-algorithm sunset dates, so
"reliable at time t" is not expressible. Recovery needs a time-parameterized cryptographic-constraints
model (algorithm → date until which it is acceptable).

**Lands: when `Policy` carries time-parameterized cryptographic constraints** (algorithm sunset
dates). Until then the outcome stays INDETERMINATE/CRYPTO_CONSTRAINTS_FAILURE_NO_POE (conservative).

## Timestamp coherence (step 4)e) — TIMESTAMP_ORDER_FAILURE

For the tokens remaining in the set, §5.5 checks the coherence of the times: a SignatureTimeStamp must
be posterior to any content-time-stamp, applying RFC 3161 §2.4.2 ordering. Each token is already
validated individually (imprint + TSA trust); the cross-token ordering is not checked, so an incoherent
ordering is not yet flagged as INDETERMINATE/TIMESTAMP_ORDER_FAILURE. Only reachable with
content-timestamps or multiple signature-timestamps.

**Lands: 17d** (with the LTA timestamp-chain coherence work, which checks the same kind of ordering
across the archive-timestamp chain). Add the `TimestampOrderFailure` sub-indication then.

## Time-stamp delay (step 5)

If the validation constraints specify a time-stamp delay, §5.5 checks the claimed signing-time plus
the delay is after best-signature-time. There is no time-stamp-delay constraint in the policy model.

**Lands: when validation constraints carry a time-stamp-delay policy.**

## SAV at best-signature-time + current-time crypto re-check (steps 8–10)

Step 8 re-runs Signature Acceptance Validation with best-signature-time as the validation time, and
step 10 re-applies the cryptographic constraints at current time. Both are no-ops under the current
time-independent `Policy` (SAV at best-signature-time ≡ SAV at current time, already done in step 2).

**Lands: when `Policy` carries time-parameterized cryptographic constraints** (same trigger as
step 4)c) — at that point the re-checks become meaningful and must be implemented).
