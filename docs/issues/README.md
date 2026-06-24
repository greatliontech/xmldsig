# Deferred issues

Tracked follow-ups. Each entry links a `docs/issues/<slug>.md` doc carrying a `Lands:` trigger
(a chunk number or a condition). Resolved at the chunk-start / close-out gates per the workflow.

| Issue | Lands | Summary |
|---|---|---|
| [transforms-xpath-xslt](transforms-xpath-xslt.md) | 18 | XPath / XPath Filter 2.0 deferred; XSLT refused by default |
| [sva-indirect-crls](sva-indirect-crls.md) | when an indirect-CRL case is demonstrated | Indirect CRLs / IDP distribution-point scoping in revocation matching (rare; vector-gated) |
| [sva-55-time-process-refinements](sva-55-time-process-refinements.md) | time-parameterized crypto constraints | SVA §5.5 deferred steps: NOT_YET_VALID precision, OUT_OF_BOUNDS_NOT_REVOKED recovery, CRYPTO recovery, timestamp coherence, time-stamp delay, SAV-at-best-sig-time |
| [sva-56-lta-refinements](sva-56-lta-refinements.md) | time-parameterized crypto constraints | SVA §5.6 deferred cases: crypto-constraints sliding, other §5.6.2.4 branches, multi-archive POE chain, external revocation data, chain model, time-stamp delay |
| [reneweddigests-v2](reneweddigests-v2.md) | with signed detached `ds:Manifest` generation support | RenewedDigestsV2 *generation* (verification already covers a present one); blocked on Manifest signing |
