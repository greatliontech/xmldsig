# Security model & verifier obligations

XML signatures are a notorious source of subtle verification flaws. The library's verifier is built
around the maxim **"only what is signed, and seen to be signed, is secure."** The obligations below
are normative; each maps to a project invariant and is enforced in code, not left to the caller.

## 1. Signature wrapping — INV-REF-IS-WHAT-APP-READS

Validation digests a *referenced node-set*. An attacker can keep the original signed element
(so the digest still matches) while injecting a same-named sibling/duplicate that the application's
business logic reads instead. Defenses:

- The verifier returns, per validated `Reference`, the **exact resolved node-set / element identity**
  it digested. The caller must consume *those* nodes, not re-`FindElement` by name.
- **Duplicate ID = hard error.** `#id` resolution that matches more than one element fails closed.
- ID resolution is restricted to recognized ID attributes (`Id` on DSig/XAdES elements, `xml:id`,
  caller-registered names) — never arbitrary attributes.
- `URI=""` (whole-document) and same-document references are resolved against the *signed* document
  as parsed, before any post-validation mutation.

## 2. Algorithm downgrade / substitution — INV-ALG-ALLOWLIST

- The verifier is configured with an **explicit allowlist** of acceptable canonicalization, digest,
  signature, and MAC algorithm URIs. A document declaring an algorithm outside the allowlist fails
  closed — the document never selects its own acceptable algorithm unchecked.
- SHA-1 digests and SHA-1-based signatures are **off by default** (verify-only, opt-in).
- Minimum key strengths (RSA modulus, EC curve) are enforced via configurable policy with safe
  defaults.

## 3. Canonicalization is dangerous to trust blindly

- A hostile `CanonicalizationMethod`/`Transform` could rewrite the `URI`s being validated or reduce
  the signature to a trivial one. The verifier only honors transforms/c14n from the allowlist
  (§2) and rejects unknown ones rather than passing data through unchanged.
- `SignedInfo` is canonicalized with its declared `CanonicalizationMethod` and the signature checked
  over that octet stream — never a text-level byte comparison (INV-SIGNEDINFO-C14N-BEFORE-VERIFY),
  which would admit comment/entity/CRLF-injection forgeries.

## 4. KeyInfo confers no trust — INV-KEYINFO-UNTRUSTED

- `KeyInfo` sits outside `SignedInfo` and is unsigned unless explicitly covered by a `Reference`.
- A key/cert from `KeyInfo` is used only after **binding to a configured trust anchor**: certificate
  path validation against caller-supplied roots, key-usage checks, and (per policy) revocation. A
  bare key in `KeyInfo` is treated as a *candidate*, never as trusted.
- Public-key `SignatureMethod` proves signer authentication; **HMAC proves only shared-key message
  authentication** and is never reported as signer identity. The caller declares which model it
  requires.

## 5. Resource / denial-of-service safety

- External `URI` dereference and `RetrievalMethod` are **disabled by default**; enabling requires an
  explicit caller-supplied resolver with its own limits. Circular `RetrievalMethod` chains are
  detected and rejected.
- Tree traversal is bounded at the parse boundary: `Parse` enforces a maximum element nesting depth
  (default 5000) and total element count (default 5,000,000), returning `ErrTraversalLimit`;
  `WithLimits(maxDepth, maxNodes)` overrides them. Because every document destined for signing or
  verifying must go through `Parse`, bounding the tree's depth there keeps all the library's recursive
  walks (signature discovery, ID resolution, canonicalization, node-set string-value) within safe
  stack depth — the limit check itself walks iteratively, so it cannot recurse into the exhaustion it
  guards against. Combined with DTD rejection (below), this closes the entity-expansion ("billion
  laughs") and pathological-nesting surfaces. etree is read in strict mode with
  `PreserveDuplicateAttrs` so duplicate-attribute attacks are visible to the hashing layer, not
  silently collapsed.
- **DTDs are rejected by default.** `internal/xmltree.Parse` refuses any document containing a
  DOCTYPE or other markup declaration (`ErrDirectiveNotAllowed`) unless the caller passes the
  explicit `AllowDTD()` opt-in. DTDs are the XXE / external-entity / entity-expansion attack
  surface, are omitted by canonicalization regardless, and do not appear in conformant
  XML-DSig/XAdES documents. Comments, CDATA, and processing instructions are unaffected. The
  opt-in path hands the source to the parser unmodified, so attribute-value normalization (§8.1)
  is not applied to DTD-bearing documents — a documented limitation accepted by the caller who
  enables it.
- XSLT transforms are refused by default (xmldsig-core1 §6.6.5 (XSLT transform)) — arbitrary computation in a
  signed document is not executed implicitly.

## 6. Error reporting

Validation errors are typed and coarse-grained; the library avoids leaking cryptographic detail or
creating timing side channels in comparison (constant-time digest/MAC comparison where applicable).

## 7. XAdES-specific

- `SigningCertificate(V2)` digest **must** match the certificate used to verify the signature
  (INV-XADES-SIGNINGCERT-BINDING) — this defeats certificate-substitution where an attacker swaps the
  `KeyInfo` certificate.
- Timestamp tokens are verified as RFC 3161/CMS signatures against their own trust anchors; an
  unverifiable or imprint-mismatched timestamp is reported, never silently accepted (INV-TS-IMPRINT).
- Long-term (X-L/A) validation is performed **at the relevant historical time** using embedded
  cert/revocation values, not at "now".
