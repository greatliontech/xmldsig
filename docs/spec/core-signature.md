# Core XML Signature (xmldsig-core1)

Namespace `ds:` = `http://www.w3.org/2000/09/xmldsig#`. DSig-1.1 additions namespace
`dsig11:` = `http://www.w3.org/2009/xmldsig11#`. Extra algorithm URIs use
`http://www.w3.org/2001/04/xmldsig-more#` and digest SHA-256/512 use
`http://www.w3.org/2001/04/xmlenc#`.

## 1. Element structure

```
<Signature Id?>
  <SignedInfo Id?>
    <CanonicalizationMethod Algorithm/>        exactly 1, Algorithm required
    <SignatureMethod Algorithm/>               exactly 1, Algorithm required
    <Reference URI? Id? Type?>                  1..*
      <Transforms>? <Transform Algorithm/>+ </Transforms>
      <DigestMethod Algorithm/>
      <DigestValue/>                            base64
    </Reference>+
  </SignedInfo>
  <SignatureValue Id?/>                         exactly 1, base64
  <KeyInfo Id?>?                                0..1
  <Object Id? MimeType? Encoding?>*             0..*
</Signature>
```

- `Reference/@URI`: absent = application-defined; `""` = whole containing document (comments
  excluded); `"#id"` = same-document element by ID; otherwise external/other.
- `Reference/@Type`: advisory only, never used to drive validation. Known values:
  `…#Object`, `…#Manifest`, `…#SignatureProperties`, and (XAdES) `…01903#SignedProperties`.
- Packaging: **enveloped** (Signature inside signed content), **enveloping** (content inside
  `ds:Object`), **detached** (sibling/external). All three are supported.

## 2. Generation (signing), in spec order

**Per Reference:** (a) apply the Transforms to the referent; (b) digest the transform output with
`DigestMethod`; (c) build the `Reference` with URI/Transforms/DigestMethod and base64 `DigestValue`.
**Signature:** (1) build `SignedInfo` with `CanonicalizationMethod`, `SignatureMethod`,
`Reference`s; (2) canonicalize `SignedInfo` with `CanonicalizationMethod`, then compute
`SignatureValue` over it with `SignatureMethod`; (3) assemble `Signature` with `SignedInfo`,
`SignatureValue`, optional `KeyInfo`, optional `Object`s.

## 3. Validation, in spec order — both phases mandatory

**Reference validation:** (1) canonicalize `SignedInfo` with its `CanonicalizationMethod`;
(2) for each `Reference`: dereference URI, run Transforms, digest with `DigestMethod`, compare to
`DigestValue` — any mismatch fails the whole signature. **Signature validation:** obtain key from
`KeyInfo`/external source; confirm `SignatureValue` over the canonicalized `SignedInfo`.

Reference validation precedes signature validation. `SignedInfo` is **always** canonicalized before
the signature is checked (INV-SIGNEDINFO-C14N-BEFORE-VERIFY).

## 4. Reference processing model — INV-DIGEST-OVER-TRANSFORMED

- **Same-document** (`#id`, `""`) ⇒ an XPath **node-set** (comments excluded for bare-name/null).
- **External** ⇒ an **octet stream**.
- Transforms form an ordered pipeline; output of step *n* feeds step *n+1*; each step consumes/
  produces a node-set or octets.
- **Node-set → octets** conversion (when the next step or the digest needs octets and no explicit
  c14n transform is present) uses **Canonical XML 1.0** (implicit c14n) — the default mandated by
  xmldsig-core1 §4.3.3.2, not exclusive c14n. The digest is over the final octets; `DigestValue`
  is always base64.

## 5. Transforms (URIs)

| Transform | URI | Status |
|---|---|---|
| C14N 1.0 / 1.1 / exclusive (±comments) | see canonicalization.md §1 | supported |
| Base64 | `http://www.w3.org/2000/09/xmldsig#base64` | supported |
| Enveloped Signature | `http://www.w3.org/2000/09/xmldsig#enveloped-signature` | supported |
| XPath filtering | `http://www.w3.org/TR/1999/REC-xpath-19991116` | chunk 18 |
| XPath Filter 2.0 | `http://www.w3.org/2002/06/xmldsig-filter2` | chunk 18 |
| XSLT | `http://www.w3.org/TR/1999/REC-xslt-19991116` | see §5.1 |

**Enveloped-signature transform** (hyphenated, lowercase URI): removes from the node-set the entire
`ds:Signature` element subtree **in which this Transform appears** (every node having that
`Signature` as ancestor-or-self), so the signature's own bytes are excluded from the digest. No
parameters; node-set → node-set.

### 5.1 XSLT decision (foreclosure flag)

XSLT transforms require a full XSLT 1.0 engine, which Go's stdlib lacks and which is a large,
security-sensitive surface (arbitrary computation in a signed document). **Decision required at
chunk 18**: implement via a vetted engine, or refuse XSLT transforms (return an explicit
"unsupported transform" error). Default until decided: **refuse** — a verifier that silently
skipped an XSLT transform would digest the wrong octets. This is recorded as an issue doc, not a
silent gap.

## 6. Algorithms — URIs and support

**Digest:** SHA-1 `…/xmldsig#sha1` (verify-only, deprecated for signing); SHA-224
`…xmldsig-more#sha224`; **SHA-256** `…xmlenc#sha256`; SHA-384 `…xmldsig-more#sha384`; SHA-512
`…xmlenc#sha512`. All supported for verify; SHA-256+ for signing.

**Signature (asymmetric):**
- RSA-PKCS1v1.5: rsa-sha1/224/256/384/512 under `…xmldsig-more#` (sha1 under `…xmldsig#`).
- RSA-PSS (RFC 6931): `…xmldsig-more#rsa-pss` family — supported (note: not in core1, added by
  RFC 6931; included because the project targets the full modern surface).
- ECDSA: ecdsa-sha1/224/256/384/512 under `…xmldsig-more#`. **SignatureValue is fixed-width
  big-endian `r‖s` (IEEE P1363), never ASN.1 DER** — INV-ECDSA-P1363. Width = ⌈curve bits/8⌉ per
  component; P-256→32, P-384→48, P-521→66 bytes each.
- DSA: dsa-sha1 `…xmldsig#dsa-sha1`, dsa-sha256 `…xmldsig11#dsa-sha256` — **verify-only**
  (signing DSA is obsolete; not generated).
- Ed25519: `…xmldsig-more#` (RFC 9231) — supported for sign & verify.

**MAC (HMAC):** hmac-sha1 `…xmldsig#hmac-sha1`; hmac-sha224/256/384/512 under `…xmldsig-more#`.
Supported, but the verifier treats an HMAC result as *message authentication only*, never signer
identity (see security.md).

**Canonicalization methods:** all six URIs from canonicalization.md §1. **Default for
`SignedInfo` when the caller does not choose: Exclusive C14N 1.0.** xmldsig-core1 names C14N 1.1
as its baseline, but this library defaults `SignedInfo` (and the per-reference data transform)
to exclusive c14n deliberately: exclusive canonicalization is relocation-stable
(INV-C14N-NS-MINIMAL), so a signature survives being moved into a different XML context, and it
is the canonicalization XAdES, SAML, and the e-invoicing profiles use in practice. Any of the
six methods may be selected explicitly; this is only the default.

## 7. KeyInfo content model

`<KeyInfo Id?>` holds zero-or-more, in any order:

- **`KeyName`** — string identifier.
- **`KeyValue`** — one of:
  - `RSAKeyValue` (`Modulus`, `Exponent`; `ds:CryptoBinary` = base64 big-endian).
  - `DSAKeyValue` (`P`,`Q`,`G`?,`Y`,`J`?,`Seed`?+`PgenCounter`?).
  - `ECKeyValue` (`dsig11:`, `Id`?; choice `ECParameters`|`NamedCurve@URI` (`urn:oid:` OID) +
    `PublicKey` base64 EC point).
- **`RetrievalMethod`** (`@URI` required, `@Type`?; optional `Transforms`) — fetch key info
  elsewhere. Guard against circular/expensive dereference (security.md).
- **`X509Data`** — one or more of: `X509IssuerSerial` (`X509IssuerName`+`X509SerialNumber`,
  deprecated in 1.1), `X509SubjectName` (RFC 4514 DN), `X509SKI` (base64 SKI value),
  `X509Certificate` (base64 DER), `X509CRL` (base64), `X509Digest` (`dsig11:` `@Algorithm`; base64
  digest of the DER cert).
- **`PGPData`**, **`SPKIData`**, **`MgmtData`** (deprecated) — parsed/round-tripped, not trusted.

ID-typed attribute recognition for `#id` resolution: schema-declared `Id` on DSig elements
(`Signature`, `SignedInfo`, `Reference`, `Object`, `Manifest`, `SignatureProperty`, `KeyInfo`,
`SignatureValue`), plus `xml:id`. Because the library does not DTD/schema-validate, it resolves
`#id` by matching `Id`/`xml:id` (and caller-registered ID attribute names). Duplicate IDs are a
hard error (signature-wrapping vector — security.md).

## 8. ds:Object, ds:Manifest, ds:SignatureProperties

- **`Object`** (`@Id? @MimeType? @Encoding?`) — arbitrary content container (enveloping data,
  XAdES `QualifyingProperties`).
- **`Manifest`** (`@Id?`, `Reference`+) — its references are **not** core-validated. Core
  validation only digests the `Manifest` element (via a `SignedInfo` Reference of `Type=…#Manifest`);
  the caller decides whether and how to validate the contained references. The library exposes
  per-reference results so the caller can apply policy.
- **`SignatureProperties`** (`@Id?`, `SignatureProperty`+ each `@Target` required `@Id?`) — extra
  signed metadata, typically referenced with `Type=…#SignatureProperties`.
