# Strict (current-time) timestamp validation in VerifyXAdES and §5.5 best-signature-time

**Lands: when the strict §5.4 timestamp-validation model is extended beyond the §5.6 LTA POE builder.**

The faithful §5.4 timestamp-validation model (validate the TSA certificate at **current time** via the
§5.3 Basic process, recovering an expired-TSA token via the §5.6.3-step-5c POE chain) now applies in the
§5.6 LTA POE builder (`buildLTAContext`). It does **not** yet apply to:

- `VerifyXAdES` / `verifyTimeStamps` — validates each SignatureTimeStamp via `verifyTimeStampToken`,
  which validates the TSA chain at the token's **self-attested genTime** (lenient).
- `bestSignatureTime` (the §5.5 process) — likewise validates SignatureTimeStamp tokens at genTime.

So a signature whose SignatureTimeStamp's TSA certificate has expired by current time is still trusted
by VerifyXAdES and by §5.5's best-signature-time (off the genTime), whereas the §5.6 process would
require a step-5c POE.

## Why this is sound today (not a false PASS)

The genTime model was adversarially reviewed and found **sound**: the genTime is the TSA's asserted time,
not freely forgeable below a real request time; defeating it requires a *compromised TSA private key*,
which is outside the normal trust model and already breaks any TSA-based assurance. So the lenient
genTime validation in VerifyXAdES/§5.5 is the established, sound behaviour, not a defect. Extending the
strict model to these layers is **defence-in-depth** (bounding a token's existence with POEs rather than
trusting its self-attested time), and a consistency improvement (so §5.5 and §5.6 agree on which
timestamps are trustworthy).

## Scope when it lands

Thread a validation time through `verifyTimeStampToken` (or its callers) so `verifyTimeStamps` and
`bestSignatureTime` validate at current time, and recover an expired-TSA SignatureTimeStamp via the same
step-5c POE machinery the §5.6 process uses. Note the behaviour change: a long-term B-T signature whose
TSA certificate has expired, carrying no archive timestamp, becomes INDETERMINATE (correct per §5.4, but
a change from the current lenient acceptance) — flag and confirm before landing.
