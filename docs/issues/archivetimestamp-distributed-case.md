# ArchiveTimeStamp distributed-case imprint

**Lands: 19**

## Context

Chunk 16 implemented the `xades141:ArchiveTimeStamp` message-digest computation for the
**not-distributed** case (EN 319 132-1 §5.5.2.3): the ArchiveTimeStamp and all the unsigned
qualifying properties it timestamps share one parent (the signature's single
`UnsignedSignatureProperties`). This is the baseline case for a signature without
countersignatures, and uses the *implicit* mechanism (no `Include` elements).

## Deferred: the distributed case (§5.5.2.4)

When the ArchiveTimeStamp and some timestamped properties do **not** share a parent — which arises
with `CounterSignature` properties that carry their own qualifying properties — the imprint's step 5
changes: each timestamped unsigned property is identified by an explicit `Include` element within
the ArchiveTimeStamp (in processing order), and validation walks those `Include` elements instead
of "the children before this timestamp". Generation emits one `Include` per timestamped property.

This is an **additive** branch: the not-distributed code (`archiveTimeStampInput` with
`beforeElem`) stays correct and is what runs when there are no cross-parent properties. The
distributed branch needs `Include` emission on build and `Include`-driven collection on verify.

## When it lands

Chunk 19 (CounterSignature). The distributed case only becomes reachable once countersignatures
with their own qualifying properties exist, so it is naturally co-designed there. Until then,
`extendLTA` produces the not-distributed (implicit) form, which is conformant for non-counter-signed
signatures.

## Disposition

Surfaced during chunk-16 spec-first against §5.5.2.4. No code change required before chunk 19.
