# DTD default/typed attributes not applied (encoding/xml limitation)

**Lands:** when a DTD-processing parse path is added (composes with the AllowDTD opt-in), or a
real interop need for DTD-defaulted attributes is demonstrated

## Context

Canonical XML requires a validating processor's view of the document: DTD `ATTLIST`-declared
**default attributes** must be added to each element, and attribute **type** governs value
normalization (a `CDATA` attribute keeps each whitespace char as a single space, while
`NMTOKENS`/`ID`/`IDREF`/etc. additionally collapse and trim whitespace runs). The W3C
Canonical XML 1.0 §3.3 and §3.4 examples both exercise this:

- §3.3 declares `<!ATTLIST e9 attr CDATA "default">`, and the canonical form shows `e9` gaining
  `attr="default"`.
- §3.4 declares `attr` as `NMTOKENS` on `normNames` (whitespace runs collapse: `' A  B '` → `A B`)
  and `id` as `ID` on `normId`.

This library does **not** apply either: `encoding/xml` (hence etree) does not process the DTD,
so ATTLIST defaults are never added and attribute-value normalization is always the `CDATA`
rule (`internal/xmltree.normalizeAttributeWhitespace`). Consequently the §3.3/§3.4 examples
cannot be used verbatim as golden vectors; the DTD-free behaviors they demonstrate are covered
by `TestC14NDifferentialVsXmllint` instead.

## Why this is low-impact today

DTDs are rejected by default (`ErrDirectiveNotAllowed`); they parse only under the explicit
`AllowDTD()` opt-in, which already documents that attribute-value normalization is not applied
to DTD documents. Conformant XML-DSig/XAdES documents do not use DTDs, and a default attribute
that is not present in the signed octets is not part of what was signed. So the gap is real
against the C14N spec text but unreachable on the default, secure path.

## Scope when it lands

- A DTD-aware parse path that materializes ATTLIST default attributes and records attribute
  types, feeding type-aware normalization (CDATA vs NMTOKENS/ID/…) into canonicalization.
- Promote the full W3C C14N 1.0 §3.3 and §3.4 examples (DTD included) to golden vectors.
- Until then, this issue (and the `internal/xmltree` package comment) records the limitation rather than claiming the
  behavior.
