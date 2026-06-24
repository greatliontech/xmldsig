# Deferred issues

Tracked follow-ups. Each entry links a `docs/issues/<slug>.md` doc carrying a `Lands:` trigger
(a chunk number or a condition). Resolved at the chunk-start / close-out gates per the workflow.

| Issue | Lands | Summary |
|---|---|---|
| [transforms-xpath-xslt](transforms-xpath-xslt.md) | 18 | XPath / XPath Filter 2.0 deferred; XSLT refused by default |
| [indirect-crl-issuer-binding](indirect-crl-issuer-binding.md) | when stricter indirect-CRL authorization / IDP scope is needed | Strict RFC 5280 §6.3.3 CRL-issuer binding + IDP distributionPoint/reason scoping (base indirect-CRL support landed, fail-safe) |
| [sva-56-chain-model-path](sva-56-chain-model-path.md) | when a chain-model path validator is available | Chain model's full path-validity model (non-overlapping CA validity); revocation-reason gating already landed |
