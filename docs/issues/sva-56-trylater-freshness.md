# §5.6.2.4 step-5: non-fresh TRY_LATER recovery (re-check freshness at the earliest POE)

**Lands: when a §5.6.2.4-step-5 earliest-POE freshness recovery is demonstrated to add value over §5.5.**

`pastSignatureValidation` recovers a **suspended** TRY_LATER (certificateHold) via the step-3 branch,
but a TRY_LATER caused by **non-fresh** revocation data (the §5.6.2.4 **step-5** case) is returned
unchanged — conservative, never a false PASS.

EN 319 102-1 §5.6.2.4 step 5: for a TRY_LATER "because the revocation information of the target
certificate was not fresh enough", determine the earliest time the signature's existence can be proven
(from the POE set) and re-run the Revocation Freshness Checker (§5.2.5) with that time; if it passes, go
to step 7.

## Why deferred (conservative, narrow)

The §5.5 process (`ValidateSignatureLTV`) already re-checks the whole chain's revocation status — which
includes the §5.2.5 freshness check — at **best-signature-time** (the earliest trusted *signature-
timestamp* time). So a not-fresh-at-current-time status that is fresh relative to the signing time is
already recovered at §5.5. The §5.6-step-5 refinement adds value only in the narrow case where the
**earliest POE** (e.g. from an *archive* timestamp, which §5.5 does not consult) is earlier than §5.5's
best-signature-time AND that earlier time makes the otherwise-stale data fresh. Until such a case is
demonstrated, the conservative INDETERMINATE/TRY_LATER outcome stands.
