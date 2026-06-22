# XPath, XPath Filter 2.0, and XSLT transforms

**Lands:** 18

## Context

`docs/spec/core-signature.md` §5 defines five standard transforms beyond canonicalization,
base64, and enveloped-signature. Chunk 6 implements the latter three; this issue tracks the
remaining three, all of which currently return `ErrUnsupportedTransform`:

- **XPath filtering** (`http://www.w3.org/TR/1999/REC-xpath-19991116`) — deferred; needs an
  XPath 1.0 evaluator producing a node-set membership predicate.
- **XPath Filter 2.0** (`http://www.w3.org/2002/06/xmldsig-filter2`) — deferred; set-operation
  (intersect/subtract/union) node selection over XPath.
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
