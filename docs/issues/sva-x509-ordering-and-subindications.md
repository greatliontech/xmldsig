# SVA X.509 building block: crypto-before-chain ordering + richer sub-indications

**Lands: when §5.2.6 validity/revocation ordering is refined (OUT_OF_BOUNDS_NOT_REVOKED production)**

> **Redeferred at 17d.1** (was `Lands: 17d`). The §5.6 LTA process (17d) consumes OUT_OF_BOUNDS_NO_POE
> directly and does not need the §5.2.6 ordering refinement, so these items were not folded into 17d.
> The remaining work — producing OUT_OF_BOUNDS_NOT_REVOKED / REVOCATION_OUT_OF_BOUNDS_NO_POE from
> §5.2.6, indirect CRLs, and `ErrSignedDataNotFound` scoping — is independent of the §5.6 POE
> machinery and is gated on a dedicated §5.2.6 ordering pass (it also unlocks the §5.5 step-4)d) and
> §5.6.2.4 OUT_OF_BOUNDS_NOT_REVOKED branches, see `sva-55-time-process-refinements.md` /
> `sva-56-lta-refinements.md`).

> **17c progress.** 17c.1 time-parameterized the chain + revocation checks (`validateChain`,
> `certRevocationStatus`, `checkChainRevocation` take a `validationTime`; revocation is time-aware).
> 17c.2 consumed that in the §5.5 process (`ValidateSignatureLTV`): REVOKED_* / TRY_LATER now recover
> at best-signature-time. So the **"Historical / POE validation time"** item below is **resolved**.
> The remaining items (REVOCATION_OUT_OF_BOUNDS step 8, indirect CRLs, H2 `ErrSignedDataNotFound`
> scoping, and OUT_OF_BOUNDS_NOT_REVOKED production) are **redeferred to 17d** with the §5.2.6
> validity/revocation-ordering refinement. The OUT_OF_BOUNDS_NOT_REVOKED production is also tracked in
> `sva-55-time-process-refinements.md` (its §5.5 recovery side).

Surfaced by the chunk-17a adversarial review (findings M2, L1, and the residual of H2). These all live
in the **X.509 Certificate Validation building block (EN 319 102-1 §5.2.6)** and the §5.3 step-5(f)
ordering, which 17b implements — so they are fixed there, faithfully, not patched into 17a.

**Status: M2 RESOLVED in 17b.1 (`ca58d9f`)** — `verify` now runs crypto before chain validation
(`extractSigningKey` + `validateChain` split), so a crypto failure dominates an untrusted-chain
INDETERMINATE. OUT_OF_BOUNDS_NO_POE added (gated on the signing leaf). **Remaining for 17b.2:** the
revocation sub-indications (L1 below) and H2 (`ErrSignedDataNotFound` scoping).

## M2 — report cryptographic verification result before X.509 status (§5.3.4 step 5(f), NOTE 2)

The core `Verify` runs `resolveKey` (which calls `leaf.Verify`, the X.509 chain validation) **before**
`verifyValue` (the signature-value crypto check). So a signature with **both** a bad SignatureValue
**and** an untrusted chain currently reports `INDETERMINATE/NO_CERTIFICATE_CHAIN_FOUND` — but the
faithful §5.3 outcome is `TOTAL-FAILED/SIG_CRYPTO_FAILURE` (cryptographic failure dominates and is
TOTAL-FAILED; §5.3.4 NOTE 2: other blocks assume crypto validation succeeded when X.509 returns an
INDETERMINATE sub-indication). This masks a TOTAL-FAILED as INDETERMINATE. Not a false-PASS, but a
faithfulness defect.

The fix needs the leaf public key available for `verifyValue` independent of chain trust: split
`resolveKey` into (a) extract-and-strength-check the leaf key, (b) validate the chain. Then the §5.3
process runs crypto verification with the leaf key first; only if it PASSES does it report the X.509
status. This is exactly the X.509 building-block work 17b does.

## L1 — richer X.509 sub-indications

17a maps `x509.CertificateInvalidError` to the coarse `CERTIFICATE_CHAIN_GENERAL_FAILURE`. With the
historical-time + revocation logic 17b adds, distinguish the spec's specific outcomes:
`REVOKED` / `REVOKED_NO_POE`, `EXPIRED` / `OUT_OF_BOUNDS_NO_POE` (cert validity vs validation time),
`TRY_LATER` (revocation data unavailable). `CertificateInvalidError.Reason == x509.Expired` is already
detectable; the rest come with the §5.2.5/§5.2.6 + POE work.

## H2 residual — scope `ErrSignedDataNotFound`

`validateReferences` currently wraps **all** `referenceDigestInput` failures with
`ErrSignedDataNotFound` (→ SIGNED_DATA_NOT_FOUND). That is correct for URI-dereference failures, and
unknown/disallowed transforms are pre-filtered by `checkAlgorithms`, so the realistic reach is
dereference failures. But a *permitted* transform that errors at runtime is a processing failure, not
"data not found". When 17b/18 refine reference processing, scope the wrap to the dereference step so a
runtime transform failure routes to FORMAT_FAILURE rather than SIGNED_DATA_NOT_FOUND.

## Revocation refinements deferred from the 17b.2 review (Lands: 17c / later)

17b.2 landed CRL+OCSP revocation (`ca58d9f`'s successor) with REVOKED_NO_POE / REVOKED_CA_NO_POE /
TRY_LATER, freshness (§5.2.5), and OCSP delegated-responder OCSPSigning-EKU enforcement
(INV-REVOCATION-AUTHENTIC). Remaining refinements:

- **Historical / POE validation time (17c).** Revocation and X.509 validity currently use *current*
  time (`v.now()`). The §5.5/§5.6 processes establish a proof-of-existence (timestamp) time at which
  to validate. With a POE, REVOKED_NO_POE / OUT_OF_BOUNDS_NO_POE split into the *with-POE* outcomes
  (revoked-after-best-signature-time vs before; OUT_OF_BOUNDS_NOT_REVOKED, §5.2.6 step 7).
- **REVOCATION_OUT_OF_BOUNDS_NO_POE (§5.2.6 step 8).** Verify the validation time is within the
  validity of the revocation-data issuer's certificate.
- **Indirect CRLs / IDP scoping.** CRLs are matched by issuer DN + signature-from-the-chain-issuer;
  indirect CRLs (issuingDistributionPoint `indirectCRL`, per-entry `certificateIssuer`) and
  distribution-point scoping are not honoured. Rare; revisit if a use case needs it.

## Disposition

H2 + the X.509-ordering items were owned by 17b (M2 resolved in 17b.1). The revocation refinements
above are 17c/later; 17b.2's mappings are conservative (INDETERMINATE, never a false PASS) and the
authenticity invariant is enforced + mutation-tested.
