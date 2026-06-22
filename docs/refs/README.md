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
| `en-319132-1-v131.txt` | ETSI EN 319 132-1 V1.3.1 (2024-07) | **The authoritative XAdES target** (current standard; XAdES baseline B-B/B-T/B-LT/B-LTA). `pdftotext -layout` of the ETSI deliver-portal PDF. |
| `ts-101903-v142.txt` | ETSI TS 101 903 V1.4.2 (2010-12) | **Legacy / building-block reference** — superseded by EN 319 132-1; same namespaces, normatively identical building blocks. |
| `en-319102-1-v141.txt` | ETSI EN 319 102-1 V1.4.1 (2024-06) | **The signature-validation procedures** (the algorithm EN 319 132 cites for verification): §5.3 Basic Signatures, §5.5 Time/LTV, §5.6 LTA. `pdftotext -layout` of the ETSI deliver-portal PDF. Governs chunk 17 baseline verification. |
| `xml-1.0.html` | Extensible Markup Language (XML) 1.0, 5th ed. (W3C REC 2008-11-26) | §3.3.3 attribute-value normalization (the `internal/xmltree` preprocessor). |
| `xmldsig-filter2.html` | XML-Signature XPath Filter 2.0 (W3C REC 2002-11-08) | The XPath Filter 2.0 transform (chunk 18). |
| `xpath-1.0.html` | XML Path Language (XPath) 1.0 (W3C REC 1999-11-16) | The XPath 1.0 engine for the XPath transforms (chunk 18). |
| `rfc3161.txt` | Time-Stamp Protocol (TSP), IETF RFC 3161 | RFC 3161 timestamp request/token (chunk 12). |
| `rfc5816.txt` | ESSCertIDv2 Update for RFC 3161, IETF RFC 5816 | SigningCertificateV2 in the TSA token. |
| `rfc5035.txt` | Enhanced Security Services (ESS) Update — ESSCertIDv2, IETF RFC 5035 | The ESS `IssuerSerial` structure (`IssuerSerialV2`). |
| `rfc6960.txt` | Online Certificate Status Protocol (OCSP), IETF RFC 6960 | OCSP response structure (OCSPRef, chunk 13). |

## XAdES version note (important)

The library **targets ETSI EN 319 132-1 V1.3.1** (`en-319132-1-v131.txt`), the current XAdES
standard (eIDAS-referenced; defines the XAdES baseline B-B/B-T/B-LT/B-LTA levels). It supersedes
TS 101 903 but **reuses the same XML namespaces** (`…/01903/v1.3.2#`, `…/01903/v1.4.1#`) and many
identical building blocks, so `ts-101903-v142.txt` is kept as a **legacy / building-block
reference** (and EN 319 132 normatively cites it). See [`docs/spec/README.md` §2.1](../spec/README.md)
for the full lineage and the baseline↔legacy mapping.

Both ETSI texts were fetched from the deliver portal (no HTML edition) and extracted with
`pdftotext -layout`:
- EN 319 132-1: `etsi.org/deliver/etsi_en/319100_319199/31913201/01.03.01_60/en_31913201v010301p.pdf`
- EN 319 102-1: `etsi.org/deliver/etsi_en/319100_319199/31910201/01.04.01_60/en_31910201v010401p.pdf`
- TS 101 903:   `etsi.org/deliver/etsi_ts/101900_101999/101903/01.04.02_60/ts_101903v010402p.pdf`

(The deliver portal returns 403 without a browser `User-Agent`; pass one to `curl`.)

The `*V2` properties (`SigningCertificateV2`, `SigAndRefsTimeStampV2`, `CompleteCertificateRefsV2`,
…) are **EN 319 132-1** elements (EN 319 132 §5.2.2 etc.), in the `…/v1.3.2#` namespace — they are
in scope and the **mandated/default** forms. They are *not* in TS 101 903 (which is why a prior
TS-101-903-only framing wrongly treated them as out of scope). The 2003 v1.1.1 Note
(`xades-w3c-note.html`) is out of scope.

The ETSI XSDs (`uri.etsi.org/01903/v1.3.2/XAdES.xsd`, `…/v1.4.1/XAdESv141.xsd`) are not served as
raw files (the host returns an HTML portal); the schema definitions are quoted inline in the
vendored `ts-101903-v142.txt`, so the XSD files themselves are not separately vendored.
