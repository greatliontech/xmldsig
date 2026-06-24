# Indirect CRLs / distribution-point scoping (§5.2.6 revocation)

**Lands: when an indirect-CRL interop case is demonstrated** (a real signature or test vector whose
revocation can only be resolved via an indirect CRL) — not before, because the IDP /
per-entry `certificateIssuer` ASN.1 has no Go-stdlib parser and implementing it without a vector
risks a silently-wrong scope match.

## Context

`certRevocationStatus` (`revocation.go`) matches a CRL to a certificate by issuer-DN equality
(`crl.RawIssuer == cert.RawIssuer`) plus an authenticity check (`CheckSignatureFrom(chain-issuer)`).
This is the **direct CRL** model: the CRL is issued and signed by the certificate's own issuer and
covers only that issuer's certificates.

RFC 5280 §5 also allows **indirect CRLs**: a CRL carrying an `issuingDistributionPoint` extension
with `indirectCRL = TRUE`, signed by a dedicated CRL issuer (possibly distinct from the certificate's
issuer), whose entries name their certificate's issuer per-entry via the `certificateIssuer` entry
extension. Distribution-point **scoping** (an IDP that restricts a CRL to a subset of a CA's
certificates, or to certain revocation reasons) is the related refinement.

This library does **not** honour either: an indirect CRL would fail the issuer-DN match (or the
direct authenticity check) and be ignored, and a scoped CRL is treated as covering the whole issuer.

## Why this is conservative, not a false-PASS

An unhonoured indirect/scoped CRL is simply **not used** — the certificate's revocation status falls
back to `revNoData` / the other available (direct) data, which is INDETERMINATE (e.g.
OUT_OF_BOUNDS_NO_POE / TRY_LATER), never a false PASS. The risk is the opposite of unsafe: a genuine
revocation recorded only in an indirect CRL would be missed. That matters for a relying party who
deploys indirect CRLs — hence the `Lands:` trigger is a demonstrated case, at which point the IDP and
`certificateIssuer` extensions can be parsed against a real vector.

## Scope when it lands

- Parse `issuingDistributionPoint` (OID 2.5.29.28) and the per-entry `certificateIssuer`
  (OID 2.5.29.29) ASN.1 (no Go-stdlib parser exists — `x509.RevocationList.Extensions` /
  `RevocationListEntry.ExtraExtensions` carry the raw DER).
- In `certRevocationStatus`, match an indirect CRL by its CRL-issuer signature + per-entry
  `certificateIssuer` scope rather than issuer-DN equality, and honour IDP distribution-point /
  reason scoping.
- A test vector exercising an indirect CRL revoking a certificate whose issuer differs from the CRL
  issuer.

## Disposition

Surfaced (with REVOCATION_OUT_OF_BOUNDS / OUT_OF_BOUNDS_NOT_REVOKED) by the §5.2.6 ordering pass; the
other §5.2.6 residue (OUT_OF_BOUNDS_NOT_REVOKED production, REVOCATION_OUT_OF_BOUNDS_NO_POE,
`ErrSignedDataNotFound` scoping) landed there. Indirect CRLs split out as their own narrow,
vector-gated follow-up.
