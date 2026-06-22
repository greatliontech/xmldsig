# RenewedDigestsV2 generation

**Lands: with signed detached `ds:Manifest` generation support**

(A concrete feature prerequisite, not a judgement call: this property is unreachable — and
untestable — until the library can produce/sign detached `ds:Manifest` references. The chunk that
adds signed `ds:Manifest` support fires this at its chunk-start gate.)

## What it is

EN 319 132-1 §5.5.3 (referenced from the §5.5.2.3 step-1 ArchiveTimeStamp algorithm):
`xades141:RenewedDigestsV2` recomputes, under a stronger digest algorithm, the digests of the
**detached** data objects that a signed `ds:Manifest` references — so that if the manifest's own
reference digest algorithm is broken, substitution of a detached object is still detected. It is
conditional by definition: §5.5.3 states it "shall **not** be used if the XAdES signature does not
contain any signed `ds:Manifest` referencing data objects that are detached from the signature,"
and is incorporated only "when suspected that some of the aforementioned data objects might be
substituted ... due to the weakness of the digest algorithm."

## Why it is not in chunk 16, and why that is not a silent gap

The condition that makes it apply is **unreachable for every signature this library can currently
produce or augment**, because the library does not generate signed `ds:Manifest` references at all
(it only parses them — `parse_signature.go`). Concretely:

- Signatures we produce: never contain a signed detached `ds:Manifest` ⇒ §5.5.3 forbids
  RenewedDigestsV2 ⇒ emitting nothing is the **conformant** behaviour, not a downscope.
- A foreign signature already carrying a `RenewedDigestsV2`: it is an
  `UnsignedSignatureProperties` child, so it is **already covered** by the ArchiveTimeStamp imprint
  (`archiveTimeStampInput` step 5) on both build and verify — such signatures validate today.
- The only unimplemented path is **generating** a RenewedDigestsV2 while augmenting a signature
  that has weak-digest signed detached manifests — which first requires the library to model and
  sign detached `ds:Manifest` references (and a deployment policy for "which digest algorithm is
  weakening", which §5.5.3 leaves to the relying party). Both are prerequisites of that feature,
  not of the archive timestamp.

## What lands when it lands

When signed detached `ds:Manifest` support is added: detect such manifests with weak-digest inner
references, recompute their digests under a caller-chosen stronger algorithm, build the
`RenewedDigestsV2` (CanonicalizationMethod + DigestMethod + RecomputedDigestValue+) and incorporate
it before the next ArchiveTimeStamp (it is then covered by the imprint automatically).

## Disposition

Surfaced during chunk-16 spec-first against §5.5.2.3 step 1 / §5.5.3. The archive timestamp imprint
already covers a present RenewedDigestsV2; only generation is blocked, on the concrete prerequisite
above.
