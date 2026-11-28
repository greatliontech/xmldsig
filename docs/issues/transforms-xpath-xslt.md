# General XPath 1.0, XPath Filter 2.0, and XSLT transforms

**Lands:** `user decision`

## Current contract

`xmldsig-core1` (W3C REC) §6.6 defines three programmable/query transforms beyond canonicalization,
base64, and enveloped-signature:

- **XPath filtering** (`http://www.w3.org/TR/1999/REC-xpath-19991116`) — **bounded signature-exclusion
  idioms implemented.** Both `not(ancestor-or-self::ds:Signature)` (the Spanish @firma / AutoFirma
  idiom) and `not(ancestor-or-self::*[local-name()='Signature' and namespace-uri()='http://www.w3.org/2000/09/xmldsig#'])`
  are supported as opt-in transforms (`transformXPath` in `transform.go`; enabled in `EIDASPolicy()`
  and `FacturaePolicy(...)`). All other XPath expressions fail closed with `ErrUnsupportedTransform`
  (or `ErrAlgorithmNotAllowed` when `Policy.Transform[AlgXPath]` is false).
- **XPath Filter 2.0** (`http://www.w3.org/2002/06/xmldsig-filter2`) — **bounded signature-exclusion
  idiom implemented.** `subtract /descendant::ds:Signature` (the EU DSS reference library idiom) is
  supported as an opt-in transform (`transformXPathFilter2` in `transform.go`; enabled in
  `EIDASPolicy()` and `FacturaePolicy(...)`). All other XPath Filter 2.0 operators, multi-filter
  chains, or expressions fail closed.
- **XSLT** (`http://www.w3.org/TR/1999/REC-xslt-19991116`) — **refused (`ErrUnsupportedTransform` /
  `ErrAlgorithmNotAllowed`)** per `docs/specs/security.md` §5: arbitrary stylesheet execution embedded
  inside an untrusted XML document is never run implicitly.

## Decision forks for `user decision`

### Fork 1: General XPath 1.0 and XPath Filter 2.0 evaluation

- **Alternative A (status quo — bounded idioms only):** Keep `AlgXPath` and `AlgXPathFilter2`
  restricted to the statically recognized signature-exclusion idioms required by eIDAS, EU DSS, and
  Spanish AutoFirma / Facturae, rejecting arbitrary XPath predicates with `ErrUnsupportedTransform`.
- **Alternative B (full pure-Go XPath 1.0 + `here()` + Filter 2.0 engine):** Implement a pure-Go
  XPath 1.0 lexer/parser/evaluator (including XML-DSig `here()` and Filter 2.0 `intersect` /
  `subtract` / `union` node-set operations) feeding per-node membership into `internal/c14n`, gated
  by explicit evaluation step/node budgets on `Policy`.
- **Externally visible tradeoff:** Alternative A rejects non-idiomatic third-party signatures that
  sign partial subtrees via custom XPath predicates (and AutoFirma "trifásico" `[c14n, enveloped,
  xpath]` chains requiring `here()`), in exchange for zero query-evaluation DoS amplification surface
  and zero XPath-predicate signature-wrapping ambiguity (`INV-REF-IS-WHAT-APP-READS` remains
  whole-element/whole-document). Alternative B accepts arbitrary W3C XPath / Filter 2.0 signatures
  at the cost of exposing a quadratic/combinatorial query surface to untrusted documents and
  requiring callers to inspect filtered node-set projections rather than subtree elements.

### Fork 2: XSLT transform (`AlgXSLT`)

- **Alternative A (permanent refusal):** Never execute `AlgXSLT` transforms; keep `AlgXSLT`
  permanently rejected as a verify/sign error.
- **Alternative B (caller-supplied sandboxed hook):** Add an explicit opt-in `XSLTEvaluator`
  interface on `Verifier` (with output byte caps and execution timeouts) while keeping the default
  nil (refuse).
- **Externally visible tradeoff:** Alternative A guarantees that `xmldsig` never executes
  Turing-complete document-embedded stylesheets, rejecting legacy non-eIDAS XML-DSig documents that
  rely on `AlgXSLT`. Alternative B enables legacy `AlgXSLT` verification when the caller supplies an
  external engine, shifting stylesheet sandboxing responsibility onto that caller.
