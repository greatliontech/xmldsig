# B-LT reference/value resolution completeness

**Lands: 17**

## Context

Chunk 15 added the XAdES B-LT validation-data values (`CertificateValues`,
`RevocationValues`) and `validateRefValueConsistency` (INV-XADES-REF-VALUE-MATCH): where a
`CompleteCertificateRefs`/`CompleteRevocationRefs` reference and an embedded value share an
identity, their digests must agree. That defeats *value substitution* of a referenced object,
because the references can be pinned by an XAdES-X timestamp (`SigAndRefsTimeStamp`, chunk 14).

## The residual (not closed by chunk 15)

The consistency check is *pairwise on matched identities only*. It does **not** assert that every
reference resolves to some available object, nor that every embedded value is referenced. So the
"drop the reference **and** substitute the value" variant is not caught at this layer: with no
reference left to compare against, there is nothing to disagree with. This is acceptable for
chunk 15 (the building block) but is a real property the baseline verifier must enforce.

## What chunk 17 must add

Baseline (B-LT/B-LTA) verification must, at the historical (timestamp) validation time:

1. Build the signing-certificate path from the union of `ds:KeyInfo`, `SigningCertificate`, and
   the embedded `CertificateValues` — and require it to be **complete and trusted**, so a dropped
   or substituted CA cert cannot be papered over by simply omitting its reference.
2. Resolve every `CompleteCertificateRefs`/`CompleteRevocationRefs` reference (when present, e.g.
   under an X timestamp) to a concrete object in that union — an unresolved reference is a defect,
   not a skip.
3. Drive revocation status from the embedded `RevocationValues` against the resolved path.

Until then, `XAdESResult.EmbeddedCertificates/EmbeddedCRLs/EmbeddedOCSPs` expose the parsed
material for that consumer; `validateRefValueConsistency` guarantees only that *referenced*
material has not been swapped.

## Disposition

Surfaced by the chunk-15 adversarial review (finding L1). Folds into chunk 17's per-level
validation orchestration (plan.md §17). No code change required before then.
