# verifyTimeStamps aborts the whole verification on one invalid SignatureTimeStamp

**Lands: when §5.5.4 step-3b "remove from the set and proceed" timestamp handling is adopted.**

`verifyTimeStamps` (xades_verify.go) returns an error — rejecting the entire signature — as soon as any
one SignatureTimeStamp fails CMS/imprint/chain validation. EN 319 102-1 §5.5.4 step 3b instead says to
**remove the invalid token from the set** and continue with the remaining timestamps, deriving
best-signature-time from the survivors (`bestSignatureTime` in validation.go already does this — it
silently skips a token it cannot validate).

So the two layers diverge: `bestSignatureTime` (the §5.5 best-signature-time computation) tolerates a
bad token, but `verifyTimeStamps` (the Basic-process Annex-G.2.2 / imprint pass) does not.

## Why this is conservative, not a false PASS

`verifyTimeStamps` is **stricter** than the spec: rejecting a signature because one of its timestamps is
malformed can only yield a non-PASS outcome, never a wrong TOTAL-PASSED. A relying party with a
signature carrying one good and one corrupt SignatureTimeStamp gets INDETERMINATE/FAILED rather than a
verdict from the good token alone. The fail-safe direction; tracked rather than rushed.

## Scope when it lands

Make `verifyTimeStamps` skip (rather than reject on) a SignatureTimeStamp that fails validation,
recording the survivors, so the Basic/§5.5 layers agree on the "remove from the set" semantics. The
NOT_YET_VALID (`ErrTimestampBeforeIssuance`) and after-notAfter checks then apply only to validated
tokens — which is already their effective scope, since they run after `verifyTimeStampToken` succeeds.
