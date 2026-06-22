# Bounded tree traversal (resource-exhaustion limit)

**Lands:** when a parse/verify resource-limit layer is introduced (before any untrusted-input
deployment); candidate chunk 9 (KeyInfo/parse hardening) or a dedicated hardening pass

## Context

`docs/spec/security.md` §5 requires bounded tree traversal ("traversal limit, à la goxmldsig's
`CheckLimit`") to guard against pathological inputs. Several recursive walks are currently
unbounded:

- `verifier.go` `FindSignatures`
- `idresolve.go` `resolveID`
- `transform.go` `nodeSet.stringValue`
- the `internal/c14n` element walk

DTD rejection (`internal/xmltree.Parse`) already closes entity-expansion amplification, so an
attacker needs a *literally* deeply-nested document (millions of nested elements ≈ tens of MB)
to drive recursion deep. Go grows goroutine stacks, so moderate depth (100k, probed) is fine,
but an extreme document can still abort the process via stack overflow — and the bound is a
recorded spec obligation regardless of current exploitability.

## Why deferred (not enforced in chunk 8)

The limit must be applied **coherently** across all the walks and the parse boundary (an input
size / depth cap, plus per-walk node budgets), ideally with a single configurable knob on
`Verifier`/parse rather than scattered ad-hoc counters. Bolting a counter onto one walk in the
verification chunk would be incomplete. It belongs in a focused hardening pass.

## Scope when it lands

- A configurable maximum element depth / node count enforced at parse (`xmltree.Parse`) and/or a
  shared traversal-limit helper used by the recursive walks above, returning a typed
  "limit exceeded" error.
- A regression test with a deeply-nested document asserting a clean error (not a crash).
- Default limits generous enough for real documents, overridable by the caller.
