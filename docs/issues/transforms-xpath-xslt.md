# XPath, XPath Filter 2.0, and XSLT transforms

**Lands:** 18

## Context

`xmldsig-core1` (W3C REC) §6.6 defines the standard transforms beyond canonicalization,
base64, and enveloped-signature. Chunk 6 implements the latter three; this issue tracks the
remaining three, all of which currently return `ErrUnsupportedTransform`:

- **XPath filtering** (`http://www.w3.org/TR/1999/REC-xpath-19991116`) — **partially implemented.**
  The bounded `not(ancestor-or-self::ds:Signature)` enveloped-equivalent idiom (the only XPath form
  the Spanish @firma / AutoFirma e-government stack emits, on the document reference) is supported as
  an opt-in transform (`transformXPath` in `transform.go`; tests `TestXPathIdiom*`,
  `TestXPathTransformOptIn`). It is refused unless the verifier policy allows `AlgXPath`, and any other
  XPath expression still fails closed. The **general** XPath-1.0 case (arbitrary expressions, the
  `here()` function, per-node evaluation) remains deferred — it needs a full XPath 1.0 evaluator, and
  the AutoFirma "trifásico" `[c14n, enveloped, xpath]` shape (enveloped-signature on a re-parsed
  detached node-set, which needs `here()`) is out of scope for the same reason.
- **XPath Filter 2.0** (`http://www.w3.org/2002/06/xmldsig-filter2`) — **partially implemented.**
  The bounded `subtract /descendant::ds:Signature` enveloped-equivalent idiom (the form the EU DSS
  reference library emits for enveloped XAdES) is supported as an opt-in transform
  (`transformXPathFilter2` in `transform.go`; tests `TestXPathFilter2*`), sharing the same "exclude
  every ds:Signature subtree" path as the plain-XPath idiom. It is refused unless the policy allows
  `AlgXPathFilter2`, and any other Filter 2.0 expression (other operators, multiple filters, a
  different target) fails closed. The **general** set-operation (intersect/subtract/union over
  arbitrary XPath) case remains deferred — it needs a full XPath 1.0 evaluator.
- **XSLT** (`http://www.w3.org/TR/1999/REC-xslt-19991116`) — **refused by default** per spec
  §5.1: it is arbitrary computation embedded in a signed document (a large, security-sensitive
  surface Go's stdlib cannot evaluate). A verifier that silently skipped an XSLT transform would
  digest the wrong octets, so it fails closed with an explicit error.

## Open decision (XSLT)

Per spec §5.1 the XSLT default is **refuse**. When chunk 18 lands, decide whether to keep the
refusal or add opt-in XSLT via a vetted engine. Until then, refusal is the recorded behavior, not
a silent gap.

## Scope when it lands (chunk 18)

- An XPath 1.0 engine feeding a general node-set membership predicate into the c14n engine (the
  `Excluded` subtree set added in chunk 6 generalizes to per-node membership).
- XPath Filter 2.0 set operations on top of it.
- Resolve the XSLT decision; if implemented, sandbox/limit it.
- Promote the relevant W3C XML-DSig interop transform vectors to golden tests.
