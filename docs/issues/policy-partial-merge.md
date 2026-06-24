# Partial Policy is silently replaced by DefaultPolicy when the allow-lists are unset

**Lands: when the Policy defaulting/merge model is reworked.**

`Verifier.policy()` (verifier.go) returns the **whole** `DefaultPolicy()` whenever
`v.Policy.Signature == nil`:

```go
func (v *Verifier) policy() Policy {
	if v.Policy.Signature == nil {
		return DefaultPolicy()
	}
	return v.Policy
}
```

So a caller who sets a partial `Policy` without populating the `Signature` allow-list has **every other
field silently discarded** and gets the full default. For example:

```go
v := &Verifier{Roots: roots, Policy: Policy{ValidationModel: ChainModel}} // Signature == nil
// v.policy() == DefaultPolicy(): ShellModel, no AlgorithmExpiry, no TimeStampDelay, MinRSABits=2048,
// RequireKeyInfo=false, … — the ChainModel setting is lost.
```

This affects `ValidationModel`, `AlgorithmExpiry`, `TimeStampDelay`, `MinRSABits`, `RequireKeyInfo`,
`AllowExternalReferences`, and the other allow-lists: any value set alongside a nil `Signature` is
dropped. It is **fail-safe for security** (the strict `DefaultPolicy()` is used, never a weaker policy),
but it is a usability footgun: a relying party that intends to *enable* a stricter or different setting
(e.g. ChainModel, an algorithm sunset, a time-stamp delay) can have it silently ignored.

## Current correct usage (the workaround)

Start from `DefaultPolicy()` and tweak, so the allow-lists are populated:

```go
p := DefaultPolicy()
p.ValidationModel = ChainModel
v := &Verifier{Roots: roots, Policy: p}
```

All in-tree call sites and tests already use this pattern.

## Why deferred

The fix is a defaulting/merge model change with real semantics to settle: which fields default vs.
override, whether a zero `MinRSABits` means "0" or "unset", whether an empty allow-list means "deny all"
or "use defaults". That is a deliberate API decision (and a pre-v1 clean break candidate), not a local
patch. It is **fail-safe today** (the footgun only ever yields the strict default, never a weaker
policy), so it is tracked rather than rushed. When reworked, prefer making the zero value of each field
unambiguous (e.g. a populated `DefaultPolicy()` overlay, or required-field validation that rejects a
half-built Policy) over silent whole-struct replacement.
