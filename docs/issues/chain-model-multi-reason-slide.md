# Chain model: multi-reason revocation selection can skip a compromise slide

**Lands: when chain-model multi-reason revocation selection is revisited.**

`slideControlTime` (lta.go, EN 319 102-1 §5.6.2.2 step 2b) selects the **single latest-issued** revoking
instance for a certificate and consults only *that* instance's reason via `slidesOnRevocation`. Under
the **chain model**, if a certificate is revoked by an earlier `keyCompromise` instance and then a
later-issued `superseded` (administrative) instance, the later instance wins the selection, its
administrative reason does not slide, and control-time stays at the current time — so a signature made
*after* the key compromise could be recovered as if the key were never compromised.

## Scope and severity

- **Chain model only.** The shell model (the `DefaultPolicy` default) always slides on any revocation,
  so it is unaffected. The chain model is opt-in (`Policy.ValidationModel = ChainModel`).
- Requires **two CRLs with conflicting reasons** for the same certificate (compromise then superseded),
  which is a CA misconfiguration — RFC 5280 does not contemplate downgrading a keyCompromise revocation
  to an administrative reason. So it is a low-likelihood latent issue, not a routine attack path.

## Fix when it lands

Under the chain model, the step-2b slide decision should consider whether **any** in-scope revocation
instance carries a key-compromise/unknown reason (sliding to the earliest such revocation time), rather
than only the latest-issued instance's reason. Equivalently: a compromise revocation must not be masked
by a later administrative one. The shell model is unchanged (it always slides).
