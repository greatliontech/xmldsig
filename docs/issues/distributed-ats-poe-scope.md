# Distributed ArchiveTimeStamp: Include-scoped object POE extraction

**Lands: when a distributed-ArchiveTimeStamp signature needs §5.6 object-POE recovery.**

`buildLTAContext` (lta.go) grants object proofs-of-existence from an ArchiveTimeStamp only in the
**not-distributed** case (the imprint covers every preceding unsigned property in document order = the
`seen` set). For a **distributed** ArchiveTimeStamp — one carrying `xades:Include` elements, whose
imprint covers only the Include-referenced subset (§5.5.2.4) — it grants only the signature-value POE
(`addSig`, always covered) and **skips** the object POEs, because `seen` (document order) does not match
the Include-driven covered set, and granting them would back-date an object the timestamp never covered
(a false recovery — this was a fixed soundness defect, regression-tested by
`TestBuildLTAContextDistributedArchiveNoObjectPOE`).

## What is NOT implemented

The faithful Include-scoped object POE: for a distributed ArchiveTimeStamp, lower the POE of exactly the
objects the Include list resolves to (the certificates / CRLs / OCSP responses inside the
Include-referenced `CertificateValues` / `RevocationValues` / `TimeStampValidationData` elements), at the
timestamp's generation time.

## Why this is conservative, not a false PASS

Skipping the object POEs only **withholds** recovery capability for a signature whose long-term
validation material is protected by a distributed ArchiveTimeStamp — the §5.6 process yields
INDETERMINATE rather than recovering. Never a false TOTAL-PASSED. The library itself only ever GENERATES
not-distributed archive timestamps (`extendLTA` covers all preceding properties), so this affects only
foreign signatures that use the distributed form for their validation material.

## Scope when it lands

For each `xades:Include` of a distributed ArchiveTimeStamp, resolve the referenced element and collect
the DER of the cert/CRL/OCSP objects it contains (reusing `parseEncapsulatedCerts` /
`parseEncapsulatedRevocation`); grant those objects a POE at the timestamp's generation time. A test
vector: a distributed ArchiveTimeStamp whose Include DOES cover the revocation material, recovering an
expired-certificate signature that the conservative behaviour leaves INDETERMINATE.
