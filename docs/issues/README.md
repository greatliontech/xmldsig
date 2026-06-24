# Deferred issues

Tracked follow-ups. Each entry links a `docs/issues/<slug>.md` doc carrying a `Lands:` trigger
(a chunk number or a condition). Resolved at the chunk-start / close-out gates per the workflow.

| Issue | Lands | Summary |
|---|---|---|
| [dtd-default-attributes](dtd-default-attributes.md) | when DTD parsing added | DTD ATTLIST defaults & type-aware normalization not applied (encoding/xml limit) |
| [transforms-xpath-xslt](transforms-xpath-xslt.md) | 18 | XPath / XPath Filter 2.0 deferred; XSLT refused by default |
| [traversal-limit](traversal-limit.md) | hardening pass | Bounded tree traversal (security.md §5) not yet enforced |
| [xades-cx-v2-refinements](xades-cx-v2-refinements.md) | non-baseline C/X V2 interop | V2 reference *generation* (extendC) + distributed-case V2 X-timestamps; legacy, not baseline |
| [sva-x509-ordering-and-subindications](sva-x509-ordering-and-subindications.md) | §5.2.6 ordering refinement | SVA §5.2.6 residue: REVOCATION_OUT_OF_BOUNDS, indirect CRLs, ErrSignedDataNotFound scoping, OUT_OF_BOUNDS_NOT_REVOKED production |
| [sva-55-time-process-refinements](sva-55-time-process-refinements.md) | time-parameterized crypto constraints | SVA §5.5 deferred steps: NOT_YET_VALID precision, OUT_OF_BOUNDS_NOT_REVOKED recovery, CRYPTO recovery, timestamp coherence, time-stamp delay, SAV-at-best-sig-time |
| [sva-56-lta-refinements](sva-56-lta-refinements.md) | time-parameterized crypto constraints | SVA §5.6 deferred cases: crypto-constraints sliding, other §5.6.2.4 branches, multi-archive POE chain, external revocation data, chain model, time-stamp delay |
| [reneweddigests-v2](reneweddigests-v2.md) | with signed detached `ds:Manifest` generation support | RenewedDigestsV2 *generation* (verification already covers a present one); blocked on Manifest signing |
