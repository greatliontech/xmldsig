# Indirect CRL: strict CRL-issuer binding (RFC 5280 §6.3.3) + IDP distribution-point/reason scoping

**Lands: when stricter indirect-CRL authorization or IDP scope matching is demonstrated to be needed.**

Indirect-CRL support (`crl_indirect.go`) authenticates an indirect CRL's issuer with the conservative
rule "the CRL issuer certificate chains to a configured trust root and is permitted to sign CRLs
(cRLSign)". It does **not** yet enforce the stricter RFC 5280 §6.3.3 binding that the *certificate's
own* `CRLDistributionPoints.cRLIssuer` must name the CRL issuer, nor does it honor IDP
**distributionPoint** name matching, `onlySomeReasons` reason scoping, or delta CRLs.

## Why this is fail-safe today

Indirect CRLs are consulted **only to ADD a revocation, never to assert a good status** (the module
SAFETY note + `indirectCRLRevokes`/`indirectRevInstances` return only revocations). So every
simplification here can only cause the engine to honor **more** revocations than a strict implementation
would:

- A looser CRL-issuer authorization (any trusted cRLSign certificate vs. only the CA-designated one) can
  at worst let a trusted-but-wrong CRL issuer revoke a certificate → a denial, never a bypass.
- Ignoring `distributionPoint` / `onlySomeReasons` scope applies a CRL more broadly than scoped → again,
  only more revocations.

The dangerous direction — masking a real revocation — is structurally impossible because an indirect
CRL never contributes a "good"/fresh status to the direct-path latest-issued-wins comparison or to the
§5.6.2.2 slide. So the conservative model is **fail-safe**; the strict binding only *narrows* which
revocations are honored.

## Scope when it lands

- Parse the certificate's `CRLDistributionPoints` (OID 2.5.29.31) `cRLIssuer` GeneralNames and require
  the indirect CRL's issuer DN to match (the RFC 5280 §6.3.3 (b)(1) binding).
- Honor the IDP `distributionPoint` name (match the CRL's DP against the certificate's CRLDP) and
  `onlySomeReasons` reason scoping.
- A test vector exercising a CA that delegates CRL issuance via `cRLIssuer`, plus a scoped DP case.
