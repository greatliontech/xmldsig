# Deferred issues

Tracked follow-ups. Each entry links a `docs/issues/<slug>.md` doc carrying a `Lands:` trigger
(a chunk number or a condition). Resolved at the chunk-start / close-out gates per the workflow.

| Issue | Lands | Summary |
|---|---|---|
| [transforms-xpath-xslt](transforms-xpath-xslt.md) | 18 | XPath / XPath Filter 2.0 deferred; XSLT refused by default |
| [sva-indirect-crls](sva-indirect-crls.md) | when an indirect-CRL case is demonstrated | Indirect CRLs / IDP distribution-point scoping in revocation matching (rare; vector-gated) |
| [sva-55-time-process-refinements](sva-55-time-process-refinements.md) | §5.3/§5.5 timestamp-processing split | SVA §5.5 residual: NOT_YET_VALID precision (FAILED vs the current conservative SIG_CONSTRAINTS_FAILURE) |
| [sva-56-lta-refinements](sva-56-lta-refinements.md) | §5.6 residual pass | SVA §5.6 residuals: §5.6.2.4 REVOKED_CA/suspension, step-5c TS past-validation |
| [sva-56-chain-model-path](sva-56-chain-model-path.md) | when a chain-model path validator is available | Chain model's full path-validity model (non-overlapping CA validity); revocation-reason gating already landed |
