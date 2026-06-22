# Restore the XAdES-X V2 timestamps (SigAndRefsTimeStampV2 / RefsOnlyTimeStampV2)

**Lands: 20**

(Redeferred from "alongside 17" at the chunk-17 triage: the V2 X-timestamps are legacy C/X
building-block work and have *nothing* to do with baseline verification — baseline B-B/B-T/B-LT/B-LTA
omits the C/X refs model entirely. Folding them into chunk 17 would make it incoherent, so they get
their own dedicated chunk 20.)

## Context

Chunk 14 implemented `SigAndRefsTimeStamp` / `RefsOnlyTimeStamp` (V1) and **removed** a draft of
the V2 variants (`SigAndRefsTimeStampV2` / `RefsOnlyTimeStampV2`) after a TS-101-903-only audit
concluded they were "out of scope" — TS 101 903 V1.4.2 indeed does not define them.

That conclusion was wrong because the **target standard was wrong**. The project now targets
**ETSI EN 319 132-1** (see `docs/spec/README.md` §2.1), which *does* define the V2 timestamps (they
are the mandated forms for the legacy C/X building blocks under EN 319 132). So the V2 variants are
in scope and should be restored.

## What to restore

- `SigAndRefsTimeStampV2` / `RefsOnlyTimeStampV2` in the `…/v1.4.1#` (xadesv141) namespace, per
  EN 319 132-1 (verify the exact namespace + imprint clause against `docs/refs/en-319132-1-v131.txt`
  — the V2 imprint uses the explicit-`Include` / distributed mechanism, which differs from the V1
  Implicit case the current code uses, so this is NOT just an element rename).
- An `XUseV2` option on `ExtendOptions` (mirroring `SigningCertificateV2`), and verify-side handling.
- Tests: round-trip + the covered-reference tamper test for the V2 forms.

## Note

The git history holds the removed draft: `git log --all -- xades_x.go` (the chunk-14 commit
`0318ab7` removed it). Do NOT resurrect the draft blindly — it used the V1 Implicit imprint for V2;
re-derive the V2 imprint from EN 319 132-1 §5.1.4 / the V2 timestamp clauses.
