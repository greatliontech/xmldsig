# Security model & verifier obligations

XML signatures are a notorious source of subtle verification flaws. The library's verifier is built
around the maxim **"only what is signed, and seen to be signed, is secure."** The obligations below
are normative; each maps to a project invariant and is enforced in code, not left to the caller.

## 1. Signature wrapping — INV-REF-IS-WHAT-APP-READS & INV-DUP-ID-REJECTED

Validation digests a *referenced node-set*. An attacker can keep the original signed element
(so the digest still matches) while injecting a same-named sibling/duplicate that the application's
business logic reads instead. Defenses:

- The verifier returns, per validated `Reference`, the **exact post-transform octets**
  (`ValidatedReference.DigestInput`) and the canonical payload accessor
  (`ValidatedReference.PayloadBytes()`, alongside `(*Result).DataReferences()`), setting
  `ValidatedReference.Element` to `nil` whenever the transform pipeline outputs raw octets
  (`AlgBase64`) or empty output (`len(DigestInput) == 0`). Callers must consume `PayloadBytes()` /
  `DigestInput` rather than re-`FindElement` by name or reading un-transformed live DOM subtrees.
- **Duplicate or ambiguous ID = hard error (`INV-DUP-ID-REJECTED`).** `#id` resolution that matches
  more than one element, or matches an element carrying more than one recognized ID attribute
  (e.g. `<a Id="x" xml:id="x"/>` or `<a Id="x" xml:id="y"/>`), fails closed.
- ID resolution is restricted to recognized ID attributes (`Id` on DSig/XAdES elements, `xml:id`,
  caller-registered names) — never arbitrary attributes, and structural XML-DSig/XAdES attribute
  lookups never match foreign-prefixed attributes (`evil:Id`, `evil:URI`, `evil:Target`).
- `URI=""` (whole-document) and same-document references are resolved against the *signed* document
  as parsed, before any post-validation mutation.

## 2. Algorithm downgrade / substitution — INV-ALG-ALLOWLIST

- The verifier is configured with an **explicit allowlist** of acceptable canonicalization, digest,
  signature, transform, and MAC algorithm URIs (enforced on `SignedInfo`, `Reference`s, and unsigned
  XAdES timestamp canonicalization/imprint digests alike). A document declaring an algorithm outside
  the allowlist fails closed — the document never selects its own acceptable algorithm unchecked.
- SHA-1 digests and SHA-1-based signatures are **off by default** (verify-only, opt-in via explicit
  profile policies such as `FacturaePolicy(true)`).
- Minimum key strengths (RSA modulus bits, EC curve) are enforced via configurable policy with safe
  defaults on every verification key, including keys returned by `Verifier.KeyFunc`.

## 3. Canonicalization is dangerous to trust blindly

- A hostile `CanonicalizationMethod`/`Transform` could rewrite the `URI`s being validated or reduce
  the signature to a trivial one. The verifier only honors transforms/c14n from the allowlist
  (§2) and rejects unknown ones rather than passing data through unchanged.
- `SignedInfo` is canonicalized with its declared `CanonicalizationMethod` and the signature checked
  over that octet stream — never a text-level byte comparison (`INV-SIGNEDINFO-C14N-BEFORE-VERIFY`),
  which would admit comment/entity/CRLF-injection forgeries.

## 4. KeyInfo confers no trust — INV-KEYINFO-UNTRUSTED

- `KeyInfo` sits outside `SignedInfo` and is unsigned unless explicitly covered by a `Reference`.
- In `Verify` and `VerifyXAdES`, a key/cert from `KeyInfo` is accepted only after **binding to a
  configured trust anchor**: certificate path validation against caller-supplied `Roots`, pinned
  `TrustedKeys`, or `KeyFunc`, plus key-usage and (per policy) revocation checks. In `Validate`,
  absent or unmatched trust roots produce `Indeterminate` (`NoCertificateChainFound`), never `Passed`.
- Public-key `SignatureMethod` proves signer authentication; **HMAC proves only shared-key message
  authentication** and is never reported as signer identity.

## 5. Well-formedness & resource / denial-of-service safety — INV-DUP-ATTR

- External `URI` dereference and `RetrievalMethod` are **disabled by default**; enabling requires an
  explicit caller-supplied resolver with its own limits. Circular `RetrievalMethod` chains are
  detected and rejected.
- **Well-formed single-root UTF-8 XML and zero duplicate attributes (`INV-DUP-ATTR`).**
  `Parse` and every `Verify*`/`Validate` entry point (including caller-constructed `FromEtree`
  documents) enforce valid UTF-8 (allowing at most one leading UTF-8 BOM `#xFEFF` per XML 1.0 §4.3.3
  and rejecting non-UTF-8 XML encoding declarations), exact single-root
  document structure with whitespace-only top-level character data, XML Namespaces 1.0 §2/§3
  reserved `xml`/`xmlns` and non-empty prefixed bindings, and XML 1.0 §3.1 WFC: Unique Att Spec /
  XML Namespaces 1.0 §6.3 attribute uniqueness (`ErrDuplicateAttribute`). This eliminates
  multi-root, encoding, and first-attribute-wins vs last-attribute-wins differentials between
  signature verification, canonicalization, and downstream XML unmarshaling.
- Tree traversal is bounded at the parse boundary and at verifier entry points: `Parse` enforces a
  maximum element nesting depth (default 5000) and total element count (default 5,000,000), returning
  `ErrTraversalLimit`; `WithLimits(maxDepth, maxNodes)` overrides them. `Verify`, `VerifyDocument`,
  `VerifyXAdES`, and `Validate` re-check those same bounds for caller-constructed `etree.Document`
  values that bypass `Parse`. The limit and duplicate-attribute checks walk iteratively, so they
  cannot recurse into the exhaustion they guard against.
- **DTDs are rejected by default.** `internal/xmltree.Parse` refuses any document containing a
  DOCTYPE or other markup declaration (`ErrDirectiveNotAllowed`) unless the caller passes the
  explicit `AllowDTD()` opt-in. DTDs are the XXE / external-entity / entity-expansion attack
  surface, are omitted by canonicalization regardless, and do not appear in conformant
  XML-DSig/XAdES documents. Comments, CDATA, and processing instructions are unaffected. The
  opt-in path hands the source to the parser unmodified, so attribute-value normalization (§3.3.3)
  is not applied to DTD-bearing documents — a documented limitation accepted by the caller who
  enables it.
- XSLT transforms are refused (`xmldsig-core1` §6.6.5) — arbitrary computation in a signed document
  is never executed implicitly.

## 6. Error reporting

Validation errors are typed and coarse-grained; the library avoids leaking cryptographic detail or
creating timing side channels in comparison (constant-time digest/MAC comparison where applicable).

## 7. XAdES-specific

- `SigningCertificateV2` `Cert[0]` digest (or legacy V1 `SigningCertificate` `Cert` digest, or a
  validated non-stripping `ds:Reference` covering `ds:KeyInfo` when `AllowKeyInfoReferenceBinding`
  is explicitly enabled) **must** match the certificate that verified `SignedInfo`
  (`INV-XADES-SIGNINGCERT-BINDING`) — defeating certificate-substitution attacks where an attacker
  swaps or prepends certificates in `KeyInfo`.
- Timestamp tokens are verified as RFC 3161/CMS signatures; any malformed token or message-imprint
  mismatch fails closed (`INV-TS-IMPRINT`), while untrusted/missing TSA roots yield `Indeterminate`
  in `Validate` and error in `VerifyXAdES`.
- Embedded `CertificateValues` and `RevocationValues` are DER-validated (`INV-XADES-VALUE-WELLFORMED`),
  checked for digest consistency against `Complete*Refs` (`INV-XADES-REF-VALUE-MATCH`), and CRL/OCSP
  signatures are verified against chain-validated issuers (`INV-REVOCATION-AUTHENTIC`).
- Long-term (B-LT / X-L / B-LTA / A) validation is performed **at the relevant historical POE time**
  using embedded certificate and revocation evidence, not at wall-clock "now".
