# Chain model: full path-validity model (non-overlapping CA validity)

**Lands: when a chain-model-capable certification-path validator is available.**

`Policy.ValidationModel = ChainModel` (added with the §5.6.2.2 step-2b revocation-reason gating)
selects the chain model for the §5.6 past-validation processes. It implements the **revocation** side
of the chain model faithfully: validation-time sliding (`slidesOnRevocation`) slides control-time to a
certificate's revocation time only when the revocation reason is key compromise or unknown, so an
administrative revocation (superseded, affiliationChanged, cessationOfOperation, privilegeWithdrawn)
does not invalidate signatures made before it (EN 319 102-1 §5.6.2.2 step 2b).

## What is NOT implemented

The chain model's full **path-validity model** (EN 319 102-1 §5.6.2.1 step 2 ii + the validity-model
definition, lines ~2932-2944: "all certificates are valid at the time they were used for issuing a
certificate"). Under the chain model a chain is valid even when the certificates' validity windows do
**not** overlap at any single instant — e.g. a renewed upper CA whose earlier cert had expired by the
time the leaf was issued, but which was valid when it issued the intermediate.

The prospective chain is still built with `x509.Verify` (in `buildPastChain`), which applies the
**shell** validity model: every certificate must be valid at the one `CurrentTime` (= `leaf.NotBefore`).
For a normal hierarchy (every issuer valid at the subordinate's issuance time AND at `leaf.NotBefore`)
this is equivalent. For the non-overlapping case it is **stricter**: `x509.Verify` returns no chain, so
the §5.6 process yields INDETERMINATE/NO_CERTIFICATE_CHAIN_FOUND — a **conservative** outcome, never a
false TOTAL-PASSED.

## Why deferred

A faithful chain-model path validator must run RFC 5280 §6.1 certification-path validation (basic
constraints, path length, key usage, name constraints, policy constraints) with **only** the validity
model swapped from shell to chain. Go's `crypto/x509` bundles those structural checks with the shell
validity model and exposes no hook to substitute just the validity model, so this requires
reimplementing RFC 5280 §6.1 — a large, security-sensitive effort. Hand-rolling it risks the exact
false-accept (a missed basic-constraints / name-constraints check) that the conservative shell-strict
path building avoids. It is therefore deferred until a chain-model-capable path validator (a vetted
library, or a carefully reviewed reimplementation) is available.

Until then `ChainModel` delivers the revocation-reason semantics and conservatively rejects (never
falsely accepts) the non-overlapping-validity chains. The limitation is documented on the
`ValidationModel`/`ChainModel` Go docs.
