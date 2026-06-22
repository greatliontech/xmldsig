# DSA signature verification (verify-only)

**Lands:** 9 _(redeferred from 8: DSA verification needs `ds:DSAKeyValue` parsing, which lands
with the full KeyInfo content model in chunk 9; the chunk-8 verifier is algorithm-agnostic and
will verify DSA once `verifyValue` supports it)._

## Context

`docs/spec/core-signature.md` §6 lists DSA as a verify-only signature method
(`dsa-sha1` REQUIRED for core conformance, `dsa-sha256` OPTIONAL). The chunk-1 signature
registry (`sigSchemes` in `signaturemethod.go`) implements RSA, RSA-PSS, ECDSA, and Ed25519
but **not** DSA — `verifyValue` returns an explicit "unsupported signature method" error for
the DSA URIs rather than silently passing.

## Why deferred

- DSA is obsolete; `crypto/dsa` is frozen/deprecated in the Go stdlib.
- The XML-DSig DSA `SignatureValue` encoding is the fixed-width `r‖s` concatenation sized to
  the subgroup order `q` (20 bytes each for 1024-bit/SHA-1 DSA), analogous to but distinct
  from the ECDSA P1363 codec — it needs its own encode/decode + `DSAKeyValue` parsing.
- It belongs with the verification chunk (8), where `DSAKeyValue` parsing and the algorithm
  allowlist land, not with the chunk-1 crypto foundation.

## Scope when it lands (chunk 8)

- Parse `ds:DSAKeyValue` (P, Q, G, Y) into a `*dsa.PublicKey`.
- Implement DSA `r‖s` decode sized to `len(q)` and wire `verifyValue` for `AlgDSASHA1` /
  `AlgDSASHA256`.
- Keep DSA strictly verify-only (no signing path) and off the default allowlist (SHA-1).
- Add a verification test vector (a DSA-signed document from xmlsec or a generated fixture).
