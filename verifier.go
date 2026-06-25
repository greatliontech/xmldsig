package xmldsig

import (
	"crypto"
	"crypto/dsa" //nolint:staticcheck // DSA is verify-only and obsolete, but supported for key pinning
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/beevik/etree"
	"github.com/greatliontech/xmldsig/internal/xmltree"
	"golang.org/x/crypto/ocsp"
)

// ValidationModel selects the X.509 validity model the §5.6 past-validation processes use (EN 319
// 102-1 §5.6.2.1 step 2, §5.6.2.2 step 2b). The zero value is ShellModel — the XAdES default and the
// established behavior — so an unset Policy is unchanged.
type ValidationModel int

const (
	// ShellModel: every certificate must be valid at the one validation time, and validation-time
	// sliding always slides control-time to a certificate's revocation time (EN 319 102-1 §5.6.2.2
	// step 2b, RFC 5280 §6.1). The default.
	ShellModel ValidationModel = iota
	// ChainModel (EN 319 102-1 §5.6.2.2 / §5.6.2.1; the German "Kettenmodell"): the §5.6 past-validation
	// processes validate each certificate at the time it was USED, not all at one instant. Two effects:
	//   - Revocation slide (§5.6.2.2 step 2b): validation-time sliding slides on a revocation only when the
	//     reason is key compromise or unknown — an administrative revocation (superseded,
	//     affiliationChanged, cessationOfOperation, privilegeWithdrawn) does not invalidate signatures
	//     made before it (see revocationSlideTime).
	//   - Path validity (§5.6.2.1 step 2 ii): the prospective chain is built so each CA is valid at the
	//     time it ISSUED the subordinate, accepting a chain whose certificate validity windows do not
	//     overlap at a single instant (a renewed upper CA) — see buildPastChainModel, which fails safe
	//     (conservative no-chain) for any certificate carrying a constraint it does not enforce.
	ChainModel
)

// Policy is the verifier's allow-list and strength policy: which algorithms are acceptable,
// minimum key strength, and whether external references are dereferenced. A document never
// selects its own acceptable algorithm — anything outside the policy fails closed
// (INV-ALG-ALLOWLIST, docs/spec/security.md §2).
type Policy struct {
	Canonicalization map[AlgorithmID]bool // acceptable CanonicalizationMethod / c14n transforms
	Digest           map[AlgorithmID]bool // acceptable DigestMethod
	Signature        map[AlgorithmID]bool // acceptable SignatureMethod
	Transform        map[AlgorithmID]bool // acceptable transforms (besides canonicalization)
	MinRSABits       int                  // minimum RSA modulus size; 0 disables the check
	// AlgorithmExpiry optionally records, per signature/digest algorithm, the time up to which it is
	// considered cryptographically reliable (a "sunset date", à la ETSI TS 119 312). An algorithm
	// allowed by the lists above but used at or after its sunset is INDETERMINATE/
	// CRYPTO_CONSTRAINTS_FAILURE_NO_POE in the Basic process (EN 319 102-1 §5.2.8), and recovers in the
	// §5.5 / §5.6 processes when the signature is proven (best-signature-time / a POE) to predate the
	// sunset. Absent ⇒ no sunset (the algorithm is reliable as long as it is on the allow-lists).
	AlgorithmExpiry map[AlgorithmID]time.Time
	// ValidationModel selects the X.509 validity model for the §5.6 past-validation processes
	// (ShellModel default; see ValidationModel). Affects only the §5.6.2.2 step-2b revocation slide.
	ValidationModel ValidationModel
	// TimeStampDelay optionally bounds how long after the claimed SigningTime the signature may first be
	// timestamped (EN 319 102-1 §5.5.4 step 5 / §5.6.3 step 8). When > 0 and the signature carries a
	// SigningTime, the §5.5/§5.6 processes require best-signature-time < SigningTime + TimeStampDelay;
	// otherwise the signature is INDETERMINATE/SIG_CONSTRAINTS_FAILURE (the claimed time is not credibly
	// close to the proven one). Zero disables the check.
	TimeStampDelay time.Duration

	RequireKeyInfo          bool // require a ds:KeyInfo
	AllowExternalReferences bool // permit dereferencing non-same-document references
}

// DefaultPolicy is the strict-secure default: SHA-2 digests only (no SHA-1), modern signature
// methods (no DSA, no SHA-1 signatures, no HMAC — HMAC proves shared-key authentication, not
// signer identity, docs/spec/security.md §4), RSA ≥ 2048 bits, and no external dereference.
func DefaultPolicy() Policy {
	allC14N := map[AlgorithmID]bool{
		AlgC14N10: true, AlgC14N10WithComments: true,
		AlgC14N11: true, AlgC14N11WithComments: true,
		AlgExcC14N: true, AlgExcC14NWithComments: true,
	}
	transforms := map[AlgorithmID]bool{AlgEnvelopedSignature: true, AlgBase64: true}
	for k := range allC14N {
		transforms[k] = true
	}
	return Policy{
		Canonicalization: allC14N,
		Digest:           map[AlgorithmID]bool{AlgSHA256: true, AlgSHA384: true, AlgSHA512: true},
		Signature: map[AlgorithmID]bool{
			AlgRSASHA256: true, AlgRSASHA384: true, AlgRSASHA512: true,
			AlgRSAPSSSHA256: true, AlgRSAPSSSHA384: true, AlgRSAPSSSHA512: true,
			AlgECDSASHA256: true, AlgECDSASHA384: true, AlgECDSASHA512: true,
			AlgEd25519: true,
		},
		Transform:               transforms,
		MinRSABits:              2048,
		RequireKeyInfo:          false,
		AllowExternalReferences: false,
	}
}

// Verifier validates signatures under a Policy and a trust configuration. The verification key
// is established by binding KeyInfo to a trust anchor: either a configured certificate-chain
// root set (Roots) or a caller-supplied KeyFunc. A key is never trusted merely because it
// appears in KeyInfo (INV-KEYINFO-UNTRUSTED, docs/spec/security.md §4).
type Verifier struct {
	Policy        Policy
	Roots         *x509.CertPool // trust anchors; KeyInfo certificates are chain-validated against these
	Intermediates *x509.CertPool // optional additional intermediate certificates
	// KeyFunc, if set, supplies the verification key directly (e.g. a pinned public key, or an
	// HMAC secret as []byte), bypassing certificate-chain validation. It is the caller's
	// responsibility to return only a trusted key.
	KeyFunc func(ki *KeyInfo, method AlgorithmID) (crypto.PublicKey, error)
	// TrustedKeys pins public keys: a signature whose KeyInfo carries a bare ds:KeyValue is
	// trusted only when that key matches one of these (there is no certificate chain to
	// validate). Ignored when a certificate or KeyFunc establishes trust.
	TrustedKeys []crypto.PublicKey
	// IDAttributes augments the recognized ID attributes for "#id" resolution (e.g. SAML "ID").
	IDAttributes []IDAttr
	// RequireSignaturePolicy, when non-nil, requires a XAdES-EPES signature committed to a specific
	// signature policy (its identifier, and optionally its hash): a signature whose SignaturePolicyIdentifier
	// is absent, implied, or different fails VerifyXAdES. Nil ⇒ no policy requirement. See
	// SignaturePolicyRequirement.
	RequireSignaturePolicy *SignaturePolicyRequirement
	// TSARoots are the trust anchors for timestamp (TSA) certificates: each timestamp token's TSA
	// certificate is chain-validated against these at the token's genTime. A signature that carries
	// timestamp tokens cannot validate those tokens when TSARoots is nil.
	TSARoots *x509.CertPool
	// Now supplies the time for certificate validity checks; defaults to time.Now.
	Now func() time.Time
	// CRLs and OCSPResponses supply revocation data for the EN 319 102-1 §5.2.6 revocation check,
	// in addition to any embedded in the signature (XAdES RevocationValues). Each is honoured only
	// when its signature verifies against the chain-validated issuer (INV-REVOCATION-AUTHENTIC).
	CRLs          []*x509.RevocationList
	OCSPResponses []*ocsp.Response
	// RequireRevocation, when true, requires a fresh non-revoked status for every certificate in the
	// chain (the trust anchor excepted): a certificate with no fresh revocation data makes the
	// signature INDETERMINATE/TRY_LATER. When false (default), a known revocation still fails, but
	// absent/stale data does not (lenient, suitable for signatures without embedded revocation data).
	RequireRevocation bool
	// RequireBaseline, when non-nil, requires the signature to structurally conform to the given
	// EN 319 132-1 baseline level (Table 2); a non-conforming signature makes Validate return
	// INDETERMINATE/SIG_CONSTRAINTS_FAILURE (§5.2.8 Signature Acceptance Validation). Nil ⇒ no
	// baseline-conformance requirement.
	RequireBaseline *BaselineLevel
}

// SignaturePolicyRequirement requires a XAdES-EPES signature to be committed to a specific signature
// policy. A Verifier with a non-nil RequireSignaturePolicy fails VerifyXAdES unless the signature's
// SignaturePolicyIdentifier names exactly ID (and, when Document is set, its SigPolicyHash matches).
type SignaturePolicyRequirement struct {
	// ID is the exact SigPolicyId/Identifier the signature's SignaturePolicyIdentifier must name;
	// VerifyXAdES fails if the signature's policy is absent, implied, or different. Required — a
	// non-nil requirement with an empty ID is a configuration error.
	ID string
	// Document, when non-nil, additionally verifies the signed EPES SigPolicyHash: the signature's
	// SigPolicyHash DigestValue must equal the digest of these octets under its DigestMethod, binding
	// the signature to the verifier's own trusted copy of the policy. Supply the exact octets the hash
	// is computed over — for a PDF signature policy (the common eIDAS/Facturae case) the raw PDF bytes;
	// if the SigPolicyHash declares ds:Transforms, supply the already-transformed octets (the transforms
	// are not applied here). Nil ⇒ the policy identifier is matched but its hash is not checked.
	Document []byte
}

// Result reports what a successful verification established.
type Result struct {
	Signature   *Signature
	References  []*ValidatedReference // the references whose digests were validated
	SigningCert *x509.Certificate     // the leaf certificate, when verified via a chain
	Chains      [][]*x509.Certificate
}

// ValidatedReference pairs a validated reference with the exact element it digested, so the
// caller acts on that node rather than re-resolving by name (INV-REF-IS-WHAT-APP-READS,
// docs/spec/security.md §1). Element is nil for the whole-document reference (URI="").
type ValidatedReference struct {
	Reference *Reference
	Element   *Element
}

// policy returns the effective Policy: the caller's Policy with any UNSET field defaulted from
// DefaultPolicy individually, rather than replacing a partially-configured Policy wholesale. So a caller
// who sets only e.g. ValidationModel or AlgorithmExpiry keeps the strict default allow-lists and minimum
// key strength instead of silently losing the field (the former whole-struct replacement was a footgun).
// A nil allow-list means "unset" (→ strict default); a non-nil empty map means "deny all" and is kept.
// MinRSABits == 0 is treated as unset (→ the 2048-bit default); a caller wanting no RSA minimum sets a
// negative value (checkKeyStrength disables on <= 0).
func (v *Verifier) policy() Policy {
	p := v.Policy
	if p.Canonicalization != nil && p.Digest != nil && p.Signature != nil && p.Transform != nil && p.MinRSABits != 0 {
		return p // fully specified — no defaulting needed
	}
	d := DefaultPolicy()
	if p.Canonicalization == nil {
		p.Canonicalization = d.Canonicalization
	}
	if p.Digest == nil {
		p.Digest = d.Digest
	}
	if p.Signature == nil {
		p.Signature = d.Signature
	}
	if p.Transform == nil {
		p.Transform = d.Transform
	}
	if p.MinRSABits == 0 {
		p.MinRSABits = d.MinRSABits
	}
	return p
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

func (v *Verifier) idAttrs() []IDAttr {
	if len(v.IDAttributes) == 0 {
		return defaultIDAttrs
	}
	return append(append([]IDAttr{}, defaultIDAttrs...), v.IDAttributes...)
}

// FindSignatures returns every ds:Signature element in root's subtree (root included), in
// document order.
func FindSignatures(root *Element) []*Element {
	return wrapEls(findSignatures(etreeEl(root)))
}

func findSignatures(root *etree.Element) []*etree.Element {
	if root == nil {
		return nil
	}
	var out []*etree.Element
	stack := []*etree.Element{root}
	for len(stack) > 0 {
		el := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if nsLocal(el, NamespaceDS, elemSignature) {
			out = append(out, el)
		}
		children := el.ChildElements()
		for i := len(children) - 1; i >= 0; i-- {
			stack = append(stack, children[i])
		}
	}
	return out
}

func checkVerificationDocument(doc *etree.Document) error {
	if doc == nil || doc.Root() == nil {
		return errors.New("xmldsig: document has no root element")
	}
	return xmltree.CheckTraversalLimits(doc, xmltree.DefaultMaxDepth, xmltree.DefaultMaxNodes)
}

// VerifyDocument finds the single ds:Signature in doc and verifies it.
func (v *Verifier) VerifyDocument(doc *Document) (*Result, error) {
	edoc := etreeDoc(doc)
	if err := checkVerificationDocument(edoc); err != nil {
		return nil, err
	}
	sigs := findSignatures(edoc.Root())
	switch len(sigs) {
	case 1:
		return v.Verify(doc, wrapEl(sigs[0]))
	case 0:
		return nil, errors.New("xmldsig: no signature found")
	default:
		return nil, fmt.Errorf("xmldsig: %d signatures found; verify one explicitly", len(sigs))
	}
}

// Verify validates the ds:Signature element sigEl within doc: it enforces the algorithm
// allow-list, validates every reference digest, binds the key to a trust anchor, and confirms
// the signature over the canonicalized SignedInfo. All checks must pass.
func (v *Verifier) Verify(doc *Document, sigEl *Element) (*Result, error) {
	res, err := v.verify(etreeDoc(doc), etreeEl(sigEl), nil)
	if err != nil {
		return nil, err // verify may return a partial result on a chain-only failure; Verify never does
	}
	return res, nil
}

// verify is the core validation, taking extra intermediate-certificate candidates (the cert-value
// union the XAdES layer assembles from CertificateValues). The order follows EN 319 102-1 §5.3.4:
// algorithm constraints, reference (hash) verification and the cryptographic signature check all
// run BEFORE the X.509 chain is validated, so a cryptographic failure (TOTAL-FAILED) is reported in
// preference to an INDETERMINATE chain status (step 5(f) / NOTE 2).
func (v *Verifier) verify(doc *etree.Document, sigEl *etree.Element, extraIntermediates []*x509.Certificate) (*Result, error) {
	if err := checkVerificationDocument(doc); err != nil {
		return nil, err
	}
	policy := v.policy()
	sig, err := parseSignature(sigEl)
	if err != nil {
		return nil, err
	}
	si := sig.SignedInfo

	if err := v.checkAlgorithms(si, policy); err != nil {
		return nil, err
	}

	validated, err := v.validateReferences(doc, si)
	if err != nil {
		return nil, err
	}

	key, leaf, err := v.extractSigningKey(sig, si.SignatureMethod, policy)
	if err != nil {
		return nil, err
	}

	c14n, err := canonicalizeNodeSet(&nodeSet{doc: doc, apex: si.el}, si.CanonicalizationMethod, si.C14NInclusivePrefixes)
	if err != nil {
		return nil, err
	}
	if err := verifyValue(si.SignatureMethod, key, c14n, sig.SignatureValue); err != nil {
		return nil, err
	}

	// References and the signature value are now validated. Chain validation runs only after the
	// cryptographic checks succeed (§5.3.4 step 5(f)). On a CHAIN-only failure the result is returned
	// alongside the error (Chains empty): the signed octets are authentic, so VerifyXAdES can still
	// evaluate the XAdES element invariants — a §5.5/§5.6 recovery from the chain status must not reach
	// PASSED while skipping them. The public Verify maps any error to (nil, err).
	res := &Result{Signature: sig, References: validated, SigningCert: leaf}
	if leaf != nil {
		chains, err := v.validateChain(leaf, sig.KeyInfo, extraIntermediates, v.now())
		if err != nil {
			return res, err
		}
		res.Chains = chains
	}
	return res, nil
}

// policedAlgorithm is one algorithm a signature uses, paired with the policy allow-list it must
// belong to and a label for the gate's diagnostics.
type policedAlgorithm struct {
	alg     AlgorithmID
	allowed map[AlgorithmID]bool
	what    string
}

// signedInfoAlgorithms enumerates every algorithm a SignedInfo uses with the policy allow-list it
// must be on, in order: the CanonicalizationMethod, the SignatureMethod, then per reference the
// DigestMethod and each Transform (a canonicalization transform against the c14n list, any other
// against the transform list). It is the SINGLE SOURCE OF TRUTH for which algorithms the policy
// governs: both the Basic gate (checkAlgorithms) and the §5.5/§5.6 recovery re-check
// (checkCryptoConstraintsAt) iterate it, so the recovery can never police a NARROWER set than the
// gate — the drift that would otherwise let a forbidden c14n/transform recover to PASSED without
// cryptographic verification (see checkCryptoConstraintsAt).
func signedInfoAlgorithms(si *SignedInfo, policy Policy) []policedAlgorithm {
	out := []policedAlgorithm{
		{si.CanonicalizationMethod, policy.Canonicalization, "canonicalization"},
		{si.SignatureMethod, policy.Signature, "signature method"},
	}
	for _, ref := range si.References {
		out = append(out, policedAlgorithm{ref.DigestMethod, policy.Digest, "digest"})
		for _, t := range ref.Transforms {
			if isCanonicalizationAlgorithm(t.Algorithm) {
				out = append(out, policedAlgorithm{t.Algorithm, policy.Canonicalization, "canonicalization transform"})
			} else {
				out = append(out, policedAlgorithm{t.Algorithm, policy.Transform, "transform"})
			}
		}
	}
	return out
}

// checkAlgorithms enforces the policy allow-list over the declared algorithms before any
// cryptographic work, so a hostile or downgraded algorithm fails closed.
func (v *Verifier) checkAlgorithms(si *SignedInfo, policy Policy) error {
	for _, a := range signedInfoAlgorithms(si, policy) {
		if !a.allowed[a.alg] {
			return fmt.Errorf("%w: %s %q", ErrAlgorithmNotAllowed, a.what, a.alg)
		}
	}
	// External-reference dereference is a reachability policy, not an algorithm constraint.
	for _, ref := range si.References {
		if !policy.AllowExternalReferences && ref.HasURI && !isSameDocumentURI(ref.URI) {
			return fmt.Errorf("xmldsig: external reference %q not allowed by policy", ref.URI)
		}
	}
	return nil
}

func isSameDocumentURI(uri string) bool {
	return uri == "" || strings.HasPrefix(uri, "#")
}

// validateReferences recomputes each reference digest and compares it (in constant time) to
// the stored DigestValue, recording the validated element identity.
func (v *Verifier) validateReferences(doc *etree.Document, si *SignedInfo) ([]*ValidatedReference, error) {
	idAttrs := v.idAttrs()
	var out []*ValidatedReference
	for _, ref := range si.References {
		input, err := referenceDigestInput(ref, doc, idAttrs)
		if err != nil {
			// referenceDigestInput already classifies the failure (ErrSignedDataNotFound for a
			// dereference failure, ErrReferenceProcessing for a transform/canonicalization failure); add
			// the reference identity without flattening that distinction.
			return nil, fmt.Errorf("reference %q: %w", ref.URI, err)
		}
		sum, err := digest(ref.DigestMethod, input)
		if err != nil {
			return nil, err
		}
		if subtle.ConstantTimeCompare(sum, ref.DigestValue) != 1 {
			return nil, fmt.Errorf("%w: reference %q", ErrDigestMismatch, ref.URI)
		}
		out = append(out, &ValidatedReference{Reference: ref, Element: wrapEl(v.resolvedElement(doc, ref))})
	}
	return out, nil
}

// resolvedElement returns the element a same-document reference resolved to (the identity the
// caller must act on), or nil for the whole-document reference / external references.
func (v *Verifier) resolvedElement(doc *etree.Document, ref *Reference) *etree.Element {
	if !ref.HasURI || ref.URI == "" || ref.URI[0] != '#' {
		return nil
	}
	el, err := resolveID(doc.Root(), ref.URI[1:], v.idAttrs())
	if err != nil {
		return nil
	}
	return el
}

// extractSigningKey establishes the verification key WITHOUT validating a certificate chain. With
// KeyFunc set, it is used directly; otherwise the leaf certificate / pinned KeyValue from
// KeyInfo/X509Data supplies the key (INV-KEYINFO-UNTRUSTED). The returned leaf is non-nil exactly
// when a chain must subsequently be validated (i.e. KeyInfo carried a certificate); it is nil for
// KeyFunc and pinned-KeyValue trust, which have no chain.
//
// Separating key extraction from chain validation lets the cryptographic signature check run
// BEFORE the X.509 status is reported, per EN 319 102-1 §5.3.4 step 5(f) / NOTE 2 — a cryptographic
// failure (TOTAL-FAILED) must dominate an INDETERMINATE chain sub-indication.
func (v *Verifier) extractSigningKey(sig *Signature, method AlgorithmID, policy Policy) (crypto.PublicKey, *x509.Certificate, error) {
	if policy.RequireKeyInfo && sig.KeyInfo == nil {
		return nil, nil, errors.New("xmldsig: policy requires KeyInfo but none present")
	}
	if v.KeyFunc != nil {
		key, err := v.KeyFunc(sig.KeyInfo, method)
		if err != nil {
			return nil, nil, err
		}
		return key, nil, nil
	}
	if sig.KeyInfo == nil {
		return nil, nil, fmt.Errorf("%w: no KeyInfo and no KeyFunc to supply a trusted key", ErrNoSigningCertificate)
	}
	certs := keyInfoCertificates(sig.KeyInfo)
	if len(certs) == 0 {
		// No certificate to chain-validate: a bare ds:KeyValue is trusted only by pinning
		// against TrustedKeys (there is no chain to validate) — INV-KEYINFO-UNTRUSTED.
		if pub := matchTrustedKey(sig.KeyInfo.KeyValue, v.TrustedKeys); pub != nil {
			if err := checkKeyStrength(pub, policy); err != nil {
				return nil, nil, err
			}
			return pub, nil, nil
		}
		return nil, nil, fmt.Errorf("%w: KeyInfo has no certificate, and KeyValue not pinned in TrustedKeys", ErrNoSigningCertificate)
	}
	leaf := certs[0]
	if err := checkKeyStrength(leaf.PublicKey, policy); err != nil {
		return nil, nil, err
	}
	return leaf.PublicKey, leaf, nil
}

// validateChain validates the leaf certificate's chain to the configured trust roots, using the
// KeyInfo certificates after the leaf plus extraIntermediates (e.g. embedded CertificateValues —
// the EN 319 102-1 §5.2.6 "Other Certificates") as intermediate candidates.
func (v *Verifier) validateChain(leaf *x509.Certificate, keyInfo *KeyInfo, extraIntermediates []*x509.Certificate, validationTime time.Time) ([][]*x509.Certificate, error) {
	if v.Roots == nil {
		return nil, errors.New("xmldsig: no trust roots configured; KeyInfo certificate cannot be trusted")
	}
	inter := x509.NewCertPool()
	if v.Intermediates != nil {
		inter = v.Intermediates.Clone()
	}
	if certs := keyInfoCertificates(keyInfo); len(certs) > 1 {
		for _, c := range certs[1:] {
			inter.AddCert(c)
		}
	}
	for _, c := range extraIntermediates {
		inter.AddCert(c)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         v.Roots,
		Intermediates: inter,
		CurrentTime:   validationTime,
		// XML-DSig signing certificates do not carry a server-auth EKU; do not require one.
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, fmt.Errorf("xmldsig: certificate chain not trusted: %w", err)
	}
	// Basic key-usage check (Go's x509.Verify does not enforce it): a signing certificate that
	// declares a KeyUsage extension must permit signing (digitalSignature or contentCommitment)
	// — docs/spec/security.md §4.
	if leaf.KeyUsage != 0 && leaf.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) == 0 {
		return nil, errors.New("xmldsig: leaf certificate key usage does not permit signing")
	}
	return chains, nil
}

// matchTrustedKey returns candidate if it equals one of the pinned trusted keys, else nil.
func matchTrustedKey(candidate crypto.PublicKey, trusted []crypto.PublicKey) crypto.PublicKey {
	for _, t := range trusted {
		if publicKeysEqual(candidate, t) {
			return candidate
		}
	}
	return nil
}

// publicKeysEqual compares two public keys. RSA/ECDSA/Ed25519 keys provide Equal; DSA keys do
// not, so they are compared component-wise.
func publicKeysEqual(a, b crypto.PublicKey) bool {
	if eq, ok := a.(interface{ Equal(crypto.PublicKey) bool }); ok {
		return eq.Equal(b)
	}
	da, ok := a.(*dsa.PublicKey)
	if !ok {
		return false
	}
	db, ok := b.(*dsa.PublicKey)
	if !ok {
		return false
	}
	return da.Y.Cmp(db.Y) == 0 && da.P.Cmp(db.P) == 0 && da.Q.Cmp(db.Q) == 0 && da.G.Cmp(db.G) == 0
}

// checkKeyStrength enforces the policy minimum key strength.
func checkKeyStrength(pub crypto.PublicKey, policy Policy) error {
	if policy.MinRSABits <= 0 {
		return nil
	}
	if rsaPub, ok := pub.(interface{ Size() int }); ok {
		if bits := rsaPub.Size() * 8; bits < policy.MinRSABits {
			return fmt.Errorf("xmldsig: RSA key %d bits below policy minimum %d", bits, policy.MinRSABits)
		}
	}
	return nil
}
