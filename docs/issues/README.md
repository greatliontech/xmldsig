# Deferred issues

Tracked follow-ups. Each entry links a `docs/issues/<slug>.md` doc carrying a `Lands:` trigger
(a chunk number or a condition). Resolved at the chunk-start / close-out gates per the workflow.

| Issue | Lands | Summary |
|---|---|---|
| [transforms-xpath-xslt](transforms-xpath-xslt.md) | 18 | XPath / XPath Filter 2.0 deferred; XSLT refused by default |
| [indirect-crl-issuer-binding](indirect-crl-issuer-binding.md) | when stricter indirect-CRL authorization / IDP scope is needed | Strict RFC 5280 §6.3.3 CRL-issuer binding + IDP distributionPoint/reason scoping (base indirect-CRL support landed, fail-safe) |
| [timestamp-validation-strict-layers](timestamp-validation-strict-layers.md) | when the strict §5.4 model extends beyond the §5.6 LTA builder | Strict current-time timestamp validation in VerifyXAdES + §5.5 best-signature-time (the §5.6.3-step-5c POE chain landed in the §5.6 LTA builder) |
| [sva-56-trylater-freshness](sva-56-trylater-freshness.md) | when a step-5 earliest-POE freshness recovery adds value | §5.6.2.4 step-5 non-fresh-TRY_LATER recovery (suspended TRY_LATER already landed) |
| [sva-56-chain-model-path](sva-56-chain-model-path.md) | when a chain-model path validator is available | Chain model's full path-validity model (non-overlapping CA validity); revocation-reason gating already landed |
| [chain-model-multi-reason-slide](chain-model-multi-reason-slide.md) | when chain-model multi-reason selection is revisited | Chain model: a later administrative revocation can mask an earlier keyCompromise slide (chain-model only, opt-in) |
| [policy-partial-merge](policy-partial-merge.md) | when the Policy defaulting/merge model is reworked | A partial Policy (nil Signature allow-list) is silently replaced by DefaultPolicy, dropping other set fields (fail-safe, but a footgun) |
| [timestamp-set-strict-abort](timestamp-set-strict-abort.md) | when §5.5.4 step-3b remove-from-set timestamp handling is adopted | verifyTimeStamps rejects the whole signature on one invalid SignatureTimeStamp instead of removing it from the set (stricter, never a false PASS) |
| [distributed-ats-poe-scope](distributed-ats-poe-scope.md) | when a distributed-ArchiveTimeStamp signature needs §5.6 object-POE recovery | Distributed ArchiveTimeStamp grants no object POEs (conservative); Include-scoped object POE extraction not yet implemented (over-claim defect fixed) |
