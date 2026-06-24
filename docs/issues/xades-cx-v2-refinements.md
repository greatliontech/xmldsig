# XAdES-C/X V2 refinements: V2 reference generation + distributed X-timestamps

**Lands:** when a use case needs full legacy XAdES-C/X V2 generation (non-baseline interop)

Chunk 20 restored the EN 319 132-1 §A.1.5 **V2 X-timestamps** (`SigAndRefsTimeStampV2` /
`RefsOnlyTimeStampV2`, `ExtendOptions.XUseV2`), not-distributed case. Two adjacent gaps in the legacy
C/X building blocks remain. Both are **non-baseline** — the EN 319 132 baseline (B-B/B-T/B-LT/B-LTA)
forbids the C/X references model entirely (Table 2: `CompleteCertificateRefsV2` etc. are "shall not be
present" at B-LT/B-LTA), so these only matter for generating/verifying legacy non-baseline signatures.

## V2 reference generation (`extendC`)

`extendC` / `buildCompleteCertificateRefs` emit only the **V1** `xades:CompleteCertificateRefs`
(`xades_c.go`). There is no path to generate the **V2** `CompleteCertificateRefsV2` /
`AttributeCertificateRefsV2`. Consequence: a `XUseV2` X-timestamp built over a `LevelC` signature
covers the SignatureValue, SignatureTimeStamps and the shared `CompleteRevocationRefs`, but **not the
certificate references** (they are V1-named, and the V2 covered set looks for the V2 names). The V2
X-timestamp imprint is *correct* — it covers the V2 cert refs whenever they are present — but no
generator produces them, so `XUseV2`'s cert-ref binding is currently only exercisable by hand-injecting
a `CompleteCertificateRefsV2` element (as `addCompleteCertificateRefsV2` does in tests).

To close: add a `CUseV2` (or reuse `XUseV2`) mode to `extendC` that emits `CompleteCertificateRefsV2`
(IssuerSerialV2 cert refs, xadesv141) and `AttributeCertificateRefsV2`, so a full V2 C+X round-trip is
producible end-to-end.

## Distributed-case V2 X-timestamps (§A.1.5.1.3 / §A.1.5.2.3)

Chunk 20 implements only the **not-distributed (implicit)** V2 X-timestamp imprint, matching the
implicit-only V1 forms. The distributed case (each covered property referenced by an explicit `Include`
element) is not handled — like the §5.5.2.4 ArchiveTimeStamp distributed case (resolved in chunk 19.3),
it requires indirect incorporation, which baseline forbids. A V2 X-timestamp that *does* carry `Include`
elements currently fails closed (the implicit imprint won't match a distributed-built token → reject),
never mis-validates. To close (verification interop): mirror the 19.3 Include-driven step-5 branch for
the V2 X-timestamp imprint (`collectTimestampedProps` → an Include-driven collection).

## Note

Chunk 20 restored the V2 X-timestamps (the not-distributed case). A common misconception, worth
recording: the V2 imprint does **not** inherently use the explicit-`Include` / distributed mechanism —
§A.1.5.1.2 defines a not-distributed *implicit* case identical in shape to V1, where the V2-ness is the
covered-property names (`CompleteCertificateRefsV2`) + the v1.4.1 namespace, not the `Include`
mechanism. The distributed case is the separate §A.1.5.1.3 sub-case, tracked above.
