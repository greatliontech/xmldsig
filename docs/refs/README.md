# Vendored reference specifications

Local copies of the governing standards so the implementation can be checked against the
normative text without network access. These are reference material only; the authoritative
**requirements contract** for this library is [`docs/spec/`](../spec/), which is derived from
these. Retrieved 2026-06-22.

| File | Standard | Notes |
|---|---|---|
| `xmldsig-core1.html` | XML Signature Syntax and Processing 1.1 (W3C REC 2013-04-11) | The core signature contract. |
| `xmldsig-core-schema.xsd` | XML Signature core XSD | The `ds:` element schema. |
| `xml-c14n-1.0.html` | Canonical XML 1.0 (W3C REC 2001-03-15) | Inclusive c14n; the §3 test vectors. |
| `xml-c14n-1.1.html` | Canonical XML 1.1 (W3C REC 2008-05-02) | The `xml:*` inheritance fix. |
| `xml-exc-c14n-1.0.html` | Exclusive XML Canonicalization 1.0 (W3C REC 2002-07-18) | `PrefixList` / visibly-utilized. |
| `xades-w3c-note.html` | XML Advanced Electronic Signatures, W3C Note 2003 | **XAdES v1.1.1** — structural overview only; see version note. |
| `ts-101903-v142.txt` | ETSI TS 101 903 V1.4.2 (2010-12) | **The authoritative XAdES target.** `pdftotext -layout` of the ETSI deliver-portal PDF. |

## XAdES version note (important)

The vendored `xades-w3c-note.html` is the **2003 W3C Note (XAdES v1.1.1)** — the page originally
linked for this project. It predates the BES/EPES forms and the corrected `ArchiveTimeStamp`, none
of which this library's selected scope can express in v1.1.1. Per
[`docs/spec/README.md` §2.1](../spec/README.md), the library targets **ETSI TS 101 903 v1.3.2 +
v1.4.1**; the authoritative normative text is now vendored as **`ts-101903-v142.txt`** (TS 101 903
V1.4.2, the corrected edition, from the ETSI deliver portal —
`etsi.org/deliver/etsi_ts/101900_101999/101903/01.04.02_60/ts_101903v010402p.pdf`, extracted with
`pdftotext -layout` since ETSI publishes no HTML edition).

Note on the `*V2` properties (`SigAndRefsTimeStampV2`, `CompleteCertificateRefsV2`, …): these are
**not** in TS 101 903 (V1.4.2 §8 lists the entire `xadesv141` addition as just
`TimeStampValidationData` + `ArchiveTimeStamp`). They belong to the successor **ETSI EN 319 132-1**,
which this project does not target — so they are out of scope (see `docs/spec/xades.md` §3).

The ETSI XSDs (`uri.etsi.org/01903/v1.3.2/XAdES.xsd`, `…/v1.4.1/XAdESv141.xsd`) are not served as
raw files (the host returns an HTML portal); the schema definitions are quoted inline in the
vendored `ts-101903-v142.txt`, so the XSD files themselves are not separately vendored.
