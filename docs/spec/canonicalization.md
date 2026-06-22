# Canonicalization (C14N)

Three families, each with an *omit-comments* and a *with-comments* variant. All operate on the
XPath 1.0 data model node-set (root, element, attribute, namespace, text, comment, PI). Output is
UTF-8 octets with **no BOM, no XML declaration, no DOCTYPE**.

> Implementation note: etree is the input tree. It uses `encoding/xml`'s `RawToken()` and so
> preserves literal namespace **prefixes**, attribute **source order**, comments, and PIs. The
> engine in this library is hand-written; etree's `WriteSettings` canonical flags are **not** C14N.

## 1. Algorithm URIs (verbatim — load-bearing)

| Variant | URI |
|---|---|
| C14N 1.0, omit comments | `http://www.w3.org/TR/2001/REC-xml-c14n-20010315` |
| C14N 1.0, with comments | `http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments` |
| C14N 1.1, omit comments | `http://www.w3.org/2006/12/xml-c14n11` |
| C14N 1.1, with comments | `http://www.w3.org/2006/12/xml-c14n11#WithComments` |
| Exclusive 1.0, omit comments | `http://www.w3.org/2001/10/xml-exc-c14n#` |
| Exclusive 1.0, with comments | `http://www.w3.org/2001/10/xml-exc-c14n#WithComments` |

The trailing `#` is part of the exclusive omit-comments URI. The `InclusiveNamespaces`/`PrefixList`
parameter element lives in namespace `http://www.w3.org/2001/10/xml-exc-c14n#`.

## 2. Serialization rules (common to all three) — INV-C14N-DETERMINISM

Process nodes in document order. A node emits markup only if it is **in the node-set**; nodes not
in the set emit nothing but still contribute namespace/attribute context to descendants.

- **Root node:** emit each child in document order. No declaration, DOCTYPE, or BOM.
- **Element (in set):** `<` + QName + namespace-axis (sorted §3) + attribute-axis (sorted §3) +
  `>` + children + `</` + QName + `>`. **Empty elements are always expanded** to `<e></e>`,
  never `<e/>`. QName uses the element's original prefix (`prefix:local`) or bare `local`.
- **Element not in set:** no tags; recurse into children; its ns/attr context still propagates.
- **Text node:** string value, escaped per the **text table** (§4). CDATA sections are replaced by
  their character content, then escaped. Entity/character references are resolved first.
- **Processing instruction:** `<?` + target + (` ` + data, only if data non-empty) + `?>`. A PI
  that is a root child *before* the document element gets a **trailing** `#xA`; one *after* the
  document element gets a **leading** `#xA`.
- **Comment:** only in `#WithComments` variants: `<!--` + value + `-->`, with the same
  leading/trailing `#xA` rule as PIs when outside the document element. Otherwise emit nothing.
- Attribute values are delimited with double quotes `"`.

## 3. Ordering (exact, common to all three)

Namespace axis is emitted **before** the attribute axis.

- **Namespace nodes:** ascending by the node's local name (= the prefix). The default-namespace
  node has empty local name and sorts **first**. The `xml` prefix bound to its well-known value
  `http://www.w3.org/XML/1998/namespace` is never re-emitted as an ordinary declaration.
- **Attribute nodes:** primary key = namespace URI, secondary key = local name, both ascending by
  UCS code point. An attribute in no namespace (empty URI) sorts before any namespaced attribute.

## 4. Character escaping (exact, identical across all three)

Hex references are uppercase, no leading zeros (e.g. `&#xD;`).

**Text content** — escape only: `&`→`&amp;`, `<`→`&lt;`, `>`→`&gt;`, `#xD`→`&#xD;`.

**Attribute value** — escape only: `&`→`&amp;`, `<`→`&lt;`, `"`→`&quot;`, `#x9`→`&#x9;`,
`#xA`→`&#xA;`, `#xD`→`&#xD;`. (`>` and `'` are **not** escaped in attributes; `"` is escaped only
in attributes.)

**PI/comment values** are emitted literally (no escaping; only the delimiters are added).

A surviving literal `#xD` only arises from a source character reference (`&#xD;`); the XML parser
normalizes raw line endings `#xD#xA`/`#xD` → `#xA` before serialization.

## 5. Inclusive namespace propagation — C14N 1.0 & 1.1 (the superfluous-namespace rule)

Inclusive c14n renders the **complete in-scope namespace context** at the apex of a subset, then
suppresses redundant redeclarations downward:

> A namespace declaration is **omitted** iff the nearest **output (in-set) ancestor** already has,
> in scope and in the node-set, a namespace node with the **same prefix and same value**;
> otherwise it is rendered.

- Apex of a subset receives all in-scope declarations inherited from omitted ancestors.
- Emit `xmlns=""` only when the element is in the set, has no default namespace, and the nearest
  in-set ancestor *did* declare a default namespace (a genuine undeclaration).

## 6. C14N 1.1 vs 1.0 — the inheritable-attributes fix

Everything in §2–§5 is identical between 1.0 and 1.1. The only change is handling of `xml:*`
attributes when an element is the **apex of a document subset** (ancestors not in the node-set):

- **`xml:lang`, `xml:space`** — *simple inheritable*: if the apex lacks the attribute, copy the
  nearest in-scope ancestor's value onto the apex (same as 1.0).
- **`xml:id`** — **not** inheritable; **no processing** (the 1.0 bug of copying it down, which
  duplicates an ID, is removed).
- **`xml:base`** — **not** simple-inheritable; requires **URI-join** fix-up: combine ancestor
  `xml:base` values outermost→innermost (document order) with the apex's own `xml:base` via a
  modified RFC 3986 join: scheme not required; trailing `..` → `../` before processing; leading
  `../` preserved; collapse multiple `/` to one; preserve relative-path semantics; ignore
  fragments. Example: ancestors `foo/bar`, `..`, `..`, apex `x` (middle two omitted) ⇒ apex
  `xml:base="../../x"`.

C14N 1.0 (legacy) treats *all* `xml:*` as simple inheritable — this library implements 1.0 that
way for byte-compatibility with the 1.0 REC, and 1.1 with the corrected categorization above.

## 7. Exclusive C14N 1.0 — namespace emission — INV-C14N-NS-MINIMAL

Identical to 1.0 for escaping (§4), ordering (§3), and serialization (§2). Differs **only** in
namespace and `xml:*`-attribute handling: it does **not** import ancestor context.

**Parameter:** `InclusiveNamespaces/@PrefixList` (NMTOKENS) — whitespace-separated prefixes given
*inclusive* treatment. The token `#default` designates the default (unprefixed) namespace.

**Visibly utilized:** element E visibly utilizes (prefix P, value V) if E's QName uses P or any
attribute of E uses P; E visibly utilizes the default namespace if E itself has no prefix.

**Render a prefixed namespace node N (prefix not in PrefixList)** iff all hold:
1. N's parent element is in the node-set, **and**
2. N is visibly utilized by its parent, **and**
3. the nearest output ancestor that visibly utilizes this prefix does **not** already have an
   in-set namespace node with the same prefix and same value (else it is already covered).

**Default namespace (`#default` not in PrefixList):** output `xmlns=""` iff E visibly utilizes the
default namespace, E has no default-namespace node in the set, and the nearest output ancestor
utilizing the default namespace *does* have one (a genuine undeclaration).

**PrefixList prefixes (incl. `#default`):** treated inclusively — rendered/propagated regardless
of visible utilization, so downstream contexts that need them survive.

**`xml:*` attributes:** **not** imported into apex/orphan nodes — they appear only if explicitly
in the node-set (the inverse of C14N 1.1 §6).

This is the property that makes exclusive output stable under relocating a subtree (INV-C14N-NS-MINIMAL).

## 8. Misc handling

- XML declaration, DOCTYPE, and the internal/external subset are omitted.
- Whitespace outside the document element is discarded except the `#xA` separators in §2.
- DTD-default attributes (`ATTLIST`) and attribute-type-aware normalization (NMTOKENS/ID vs
  CDATA) are **not** applied — `encoding/xml` does not process the DTD, and DTDs are rejected by
  default anyway (docs/issues/dtd-default-attributes.md). A validating processor would add them;
  this library does not.
- Parsed entities are expanded inline. Empty elements are always `<e></e>`.
- A canonical form of a strict subset need not be well-formed XML (e.g. an apex `xmlns=""`).

### 8.1 Attribute-value normalization (parse-time prerequisite)

Canonical output of an attribute value depends on XML 1.0 §3.3.3 attribute-value
normalization having been applied during parsing: within an attribute value each literal
whitespace character (`#x9`, `#xA`, `#xD`, and a `#xD#xA` pair as one line break) is replaced
by a single space `#x20`, while whitespace introduced by a character reference (`&#x9;`,
`&#xA;`, `&#xD;`) is preserved and then escaped by §4. `encoding/xml` (hence etree) performs
neither this normalization nor the literal-vs-reference distinction it needs, so this library
applies it to the raw source before parsing (`internal/xmltree.Parse`). Callers that need
canonical-correct trees (signing, verifying) MUST parse through `xmltree.Parse`, never etree
directly. The scanner is fuzz-tested to preserve document structure exactly (only attribute-
value whitespace changes).

## 9. Conformance fixtures (mandatory)

The engine is validated against the **W3C C14N test vectors** (the 3.x series in each REC) and the
**xmldsig interop** suite — in particular line-ending, PI/comment-outside-root, default-attribute,
and superfluous-namespace / exclusive-relocation cases. These fixtures are checked into
`testdata/c14n/` and are part of the contract (a regression here is a spec violation, not a test
detail).
