package xmldsig

import (
	"bytes"
	"context"
	"crypto"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/beevik/etree"
	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
	"golang.org/x/crypto/ocsp"
)

// ErrTimestampImprintMismatch is returned when a timestamp token's RFC 3161 message imprint does
// not equal the digest of the octets the XAdES clause prescribes (INV-TS-IMPRINT).
var ErrTimestampImprintMismatch = errors.New("xmldsig: timestamp message imprint mismatch")

// errNoTSATrustRoots indicates that a timestamp token's CMS signature and message imprint matched,
// but TSA chain validation could not run because Verifier.TSARoots is nil.
var errNoTSATrustRoots = errors.New("xmldsig: no TSA trust roots configured")

// TSAClient obtains an RFC 3161 timestamp token over the given input octets. Implementations
// compute the message imprint (digest of input under hash) and return the DER-encoded
// TimeStampToken (a CMS SignedData). A nil TSAClient disables timestamping.
type TSAClient interface {
	Timestamp(ctx context.Context, input []byte, hash crypto.Hash) (tokenDER []byte, err error)
}

// DataObjectTimeStamp configures a signed data-object timestamp built at signing time. An empty
// ObjectReferences yields an AllDataObjectsTimeStamp (all data references); a non-empty list
// yields an IndividualDataObjectsTimeStamp over those references ("#refId").
type DataObjectTimeStamp struct {
	ObjectReferences []string
	Canonicalization AlgorithmID // imprint c14n; default exclusive c14n
	ImprintDigest    AlgorithmID // digest the TSA imprints; default SHA-256
}

// TimeStampInfo reports a validated timestamp token.
type TimeStampInfo struct {
	Time            time.Time
	HashAlgorithm   crypto.Hash
	TSACertificates []*x509.Certificate
	Element         *Element // the XAdESTimeStamp element it came from
}

type timestampValidationMaterial struct {
	Intermediates []*x509.Certificate
	CRLs          []*x509.RevocationList
	OCSPs         []*ocsp.Response
}

// algorithmIDForHash is the reverse of digestHashes (crypto.Hash → digest URI).
func algorithmIDForHash(h crypto.Hash) AlgorithmID {
	for id, hh := range digestHashes {
		if hh == h {
			return id
		}
	}
	return ""
}

// signatureTimeStampInput canonicalizes the ds:SignatureValue element — the imprint input for a
// SignatureTimeStamp (XAdES-T, EN 319 132-1 §5.1.4).
func signatureTimeStampInput(doc *etree.Document, sig *Signature, c14n AlgorithmID, prefixes []string) ([]byte, error) {
	if sig.sigValueEl == nil {
		return nil, errors.New("xmldsig: signature has no SignatureValue element")
	}
	return canonicalizeNodeSet(&nodeSet{doc: doc, apex: sig.sigValueEl}, c14n, prefixes)
}

// dataObjectsTimeStampInput builds the imprint input for an All/Individual DataObjectsTimeStamp:
// the concatenation, in document order, of the processed octets of each ds:Reference that is not
// the SignedProperties reference (EN 319 132-1 §5.1.4). When includeIDs is non-nil only those
// reference Ids are covered (IndividualDataObjectsTimeStamp); nil covers all (AllDataObjects).
//
// Each item is the reference's full processing result (referenceDigestInput), which is already
// octets — so the timestamp's ds:CanonicalizationMethod (which §4 applies only to node-set
// results) is informational for data-object timestamps and does not alter the imprint.
func dataObjectsTimeStampInput(doc *etree.Document, sig *Signature, idAttrs []IDAttr, includeIDs map[string]bool) ([]byte, error) {
	return dataObjectsTimeStampInputOpts(doc, sig, idAttrs, includeIDs, false)
}

func dataObjectsTimeStampInputOpts(doc *etree.Document, sig *Signature, idAttrs []IDAttr, includeIDs map[string]bool, allowLegacy bool) ([]byte, error) {
	var buf []byte
	covered := 0
	for _, ref := range sig.SignedInfo.References {
		if isSignedPropertiesType(ref.Type, allowLegacy) {
			continue
		}
		if includeIDs != nil && !includeIDs[ref.Id] {
			continue
		}
		octets, err := referenceDigestInput(ref, doc, idAttrs)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: data-object timestamp reference %q: %w", ref.URI, err)
		}
		buf = append(buf, octets...)
		covered++
	}
	if covered == 0 {
		return nil, errors.New("xmldsig: data-object timestamp covers no references")
	}
	return buf, nil
}

// buildXAdESTimeStamp constructs a XAdESTimeStampType element (XSD order: Include*,
// ds:CanonicalizationMethod, EncapsulatedTimeStamp).
func buildXAdESTimeStamp(name string, includes []string, c14n AlgorithmID, tokenDER []byte) *etree.Element {
	ts := etree.NewElement("xades:" + name)
	for _, inc := range includes {
		// referencedData="true" makes the timestamp cover each reference's PROCESSED result
		// (the data object), matching how the imprint is computed (referenceDigestInput). Without
		// it a conformant verifier timestamps the ds:Reference element itself — a different imprint
		// (EN 319 132-1 / TS 101 903 §7.2.10, §7.1.4.3.1).
		in := ts.CreateElement("xades:Include")
		in.CreateAttr(attrURI, inc)
		in.CreateAttr("referencedData", "true")
	}
	ts.CreateElement("ds:CanonicalizationMethod").CreateAttr(attrAlgorithm, string(c14n))
	ts.CreateElement("xades:EncapsulatedTimeStamp").SetText(base64.StdEncoding.EncodeToString(tokenDER))
	return ts
}

// buildXAdESTimeStampV141 constructs a XAdESTimeStampType element in the v1.4.1 namespace (the
// EN 319 132-1 §A.1.5 V2 X-timestamp forms), not-distributed (no Include elements). The
// CanonicalizationMethod (ds) and EncapsulatedTimeStamp (xades v1.3.2) children resolve their
// prefixes against the bindings on the enclosing QualifyingProperties.
func buildXAdESTimeStampV141(name string, c14n AlgorithmID, tokenDER []byte) *etree.Element {
	ts := etree.NewElement("xadesv141:" + name)
	ts.CreateAttr("xmlns:xadesv141", NamespaceXAdES141)
	ts.CreateElement("ds:CanonicalizationMethod").CreateAttr(attrAlgorithm, string(c14n))
	ts.CreateElement("xades:EncapsulatedTimeStamp").SetText(base64.StdEncoding.EncodeToString(tokenDER))
	return ts
}

// timestampC14N reads a XAdESTimeStamp's ds:CanonicalizationMethod, defaulting to Canonical XML
// 1.0 when absent (the XMLDSIG default, EN 319 132-1 §5.1.4). The resolved algorithm — read from
// the unsigned timestamp container — is held to the same policy allow-list as SignedInfo/Reference
// c14n (INV-ALG-ALLOWLIST, docs/specs/security.md §2): a timestamp must not select a canonicalization
// the verifier's policy forbids. A non-allow-listed (or unrecognized) algorithm fails closed.
func timestampC14N(tsEl *etree.Element, policy Policy) (AlgorithmID, []string, error) {
	cm := childElem(tsEl, NamespaceDS, elemCanonicalizationMethod)
	alg := AlgC14N10
	var prefixes []string
	if cm != nil {
		alg = AlgorithmID(unprefixedAttr(cm, attrAlgorithm))
		prefixes = parseInclusiveNamespaces(cm)
	}
	if !policy.Canonicalization[alg] {
		return "", nil, fmt.Errorf("%w: timestamp canonicalization %q", ErrAlgorithmNotAllowed, alg)
	}
	return alg, prefixes, nil
}

// verifyTimeStampToken parses and validates one XAdESTimeStamp element against expectedInput: it
// checks the token's CMS signature, that its message imprint equals digest(expectedInput) under
// the token's hash (INV-TS-IMPRINT), that the hash is policy-allowed, and that the TSA certificate
// chains to a trusted root at the token's genTime.
func verifyTimeStampToken(tsEl *etree.Element, expectedInput []byte, policy Policy, tsaRoots *x509.CertPool, material timestampValidationMaterial) (*TimeStampInfo, error) {
	info, p7, err := parseTimeStampToken(tsEl, expectedInput, policy)
	if err != nil {
		return nil, err
	}
	if tsaRoots == nil {
		return nil, errNoTSATrustRoots
	}
	// The Basic timestamp validation (EN 319 102-1 §5.4 → §5.3) validates the TSA certificate at the
	// token's generation time — the established behaviour used by VerifyXAdES and the §5.5
	// best-signature-time computation. This is a DELIBERATE design boundary, not a gap: the genTime model
	// is sound (the genTime is the TSA's asserted time, not forgeable below a real request without a
	// compromised TSA key), and validating at current time HERE would make a long-term B-T signature whose
	// TSA certificate has expired (and which carries no archive timestamp to provide a POE) INDETERMINATE
	// — a regression with no demonstrated fault. The strict §5.4 model (validate at current time, recover
	// an expired-TSA token via the §5.6.3-step-5c POE chain) is realised in the §5.6 LTA process
	// (buildLTAContext), where the archive-timestamp POE chain makes recovery actionable.
	if err := validateTSAChain(p7, tsaRoots, info.Time, material); err != nil {
		return nil, err
	}
	return info, nil
}

// parseTimeStampToken parses the EncapsulatedTimeStamp, verifies the CMS signature (against the token's
// embedded certificates, via timestamp.Parse) and the message imprint, and returns the token's
// generation time / TSA certificates plus the parsed CMS structure. It does NOT validate the TSA chain
// to a trust anchor — that is validateTSAChain, separated so the §5.6 process can re-validate at a
// proven-existence time (§5.6.3 step 5c).
func parseTimeStampToken(tsEl *etree.Element, expectedInput []byte, policy Policy) (*TimeStampInfo, *pkcs7.PKCS7, error) {
	enc := xadesChildOpts(tsEl, "EncapsulatedTimeStamp", policy.AllowLegacyXAdES)
	if enc == nil {
		return nil, nil, errors.New("xmldsig: timestamp has no EncapsulatedTimeStamp")
	}
	tokenDER, err := decodeBase64Element(enc)
	if err != nil {
		return nil, nil, fmt.Errorf("xmldsig: EncapsulatedTimeStamp not valid base64: %w", err)
	}
	ts, err := timestamp.Parse(tokenDER) // verifies the CMS signature using the embedded certs
	if err != nil {
		return nil, nil, fmt.Errorf("xmldsig: timestamp token: %w", err)
	}
	if len(ts.Certificates) == 0 {
		return nil, nil, errors.New("xmldsig: timestamp token carries no TSA certificate")
	}
	if algID := algorithmIDForHash(ts.HashAlgorithm); !policy.Digest[algID] {
		return nil, nil, fmt.Errorf("%w: timestamp imprint digest %v", ErrAlgorithmNotAllowed, ts.HashAlgorithm)
	}
	h := ts.HashAlgorithm.New()
	h.Write(expectedInput)
	if subtle.ConstantTimeCompare(ts.HashedMessage, h.Sum(nil)) != 1 {
		return nil, nil, ErrTimestampImprintMismatch
	}
	p7, err := pkcs7.Parse(tokenDER)
	if err != nil {
		return nil, nil, fmt.Errorf("xmldsig: timestamp token CMS: %w", err)
	}
	// RFC 3161 §2.3: the TSA signer certificate MUST carry critical id-kp-timeStamping EKU even
	// when tsaRoots is nil, so a non-TSA certificate never passes structural timestamp checks.
	if err := checkTimeStampingEKU(p7.GetOnlySigner()); err != nil {
		return nil, nil, err
	}
	return &TimeStampInfo{Time: ts.Time, HashAlgorithm: ts.HashAlgorithm, TSACertificates: ts.Certificates, Element: wrapEl(tsEl)}, p7, nil
}

// tsaChainTrustError wraps X.509 TSA certificate chain validation failures (unknown authority,
// expired TSA cert) without exposing the underlying x509 error to signing-chain classifyValidation,
// so Validate maps untrusted TSA chains to Indeterminate/SigConstraintsFailure while keeping the
// verified XAdESResult intact.
type tsaChainTrustError struct{ err error }

func (e tsaChainTrustError) Error() string {
	return fmt.Sprintf("xmldsig: TSA certificate not trusted: %v", e.err)
}

func isTSATrustIndeterminate(err error) bool {
	if errors.Is(err, errNoTSATrustRoots) {
		return true
	}
	var te tsaChainTrustError
	return errors.As(err, &te)
}

// validateTSAChain validates the TSA certificate chain of the parsed token to tsaRoots at
// validationTime, requiring the timeStamping extended key usage (RFC 3161 §2.3). material augments the
// candidate intermediate pool and supplies revocation data carried by TimeStampValidationData or the
// verifier configuration.
func validateTSAChain(p7 *pkcs7.PKCS7, tsaRoots *x509.CertPool, validationTime time.Time, material timestampValidationMaterial) error {
	intermediates := x509.NewCertPool()
	signer := p7.GetOnlySigner()
	if err := checkTimeStampingEKU(signer); err != nil {
		return err
	}
	for _, c := range p7.Certificates {
		if !c.Equal(signer) {
			intermediates.AddCert(c)
		}
	}
	for _, c := range material.Intermediates {
		if c != nil {
			intermediates.AddCert(c)
		}
	}
	// pkcs7 defaults KeyUsages to ExtKeyUsageAny, so timeStamping MUST be set explicitly — otherwise any
	// leaf chaining to a configured TSA root (e.g. a TLS cert from the same CA) is accepted as a TSA.
	opts := x509.VerifyOptions{
		Roots:         tsaRoots,
		Intermediates: intermediates,
		CurrentTime:   validationTime,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}
	if err := p7.VerifyWithOpts(opts); err != nil {
		return tsaChainTrustError{err: err}
	}
	chains, err := signer.Verify(opts)
	if err != nil {
		return tsaChainTrustError{err: err}
	}
	if err := checkTSARevocation(chains[0], material.CRLs, material.OCSPs, validationTime); err != nil {
		return err
	}
	return nil
}

func checkTSARevocation(chain []*x509.Certificate, crls []*x509.RevocationList, ocsps []*ocsp.Response, validationTime time.Time) error {
	for i := 0; i < len(chain)-1; i++ {
		switch certRevocationStatus(chain[i], chain[i+1], crls, ocsps, validationTime) {
		case revRevoked:
			return fmt.Errorf("xmldsig: TSA certificate %q is revoked at timestamp time", chain[i].Subject.String())
		case revOnHold:
			return fmt.Errorf("xmldsig: TSA certificate %q is suspended at timestamp time", chain[i].Subject.String())
		}
	}
	return nil
}

// extKeyUsageOID is the id-ce-extKeyUsage extension OID (RFC 5280 §4.2.1.12).
var extKeyUsageOID = asn1.ObjectIdentifier{2, 5, 29, 37}

// checkTimeStampingEKU enforces RFC 3161 §2.3: the TSA certificate's extended-key-usage
// extension MUST contain only id-kp-timeStamping and MUST be critical. x509.Verify only checks
// that timeStamping is present in the chain, so a multi-purpose (e.g. TLS+TSA) certificate would
// otherwise be accepted as a timestamper.
func checkTimeStampingEKU(cert *x509.Certificate) error {
	if cert == nil {
		return errors.New("xmldsig: timestamp token has no signer certificate")
	}
	if len(cert.UnknownExtKeyUsage) != 0 ||
		len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageTimeStamping {
		return errors.New("xmldsig: TSA certificate extended key usage must be exactly id-kp-timeStamping (RFC 3161 §2.3)")
	}
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(extKeyUsageOID) {
			if !ext.Critical {
				return errors.New("xmldsig: TSA certificate extended-key-usage extension must be critical (RFC 3161 §2.3)")
			}
			return nil
		}
	}
	return errors.New("xmldsig: TSA certificate has no extended-key-usage extension (RFC 3161 §2.3)")
}

// HTTPTSAClient is a TSAClient that POSTs RFC 3161 requests to an HTTP timestamp authority.
type HTTPTSAClient struct {
	URL        string
	HTTPClient *http.Client      // defaults to http.DefaultClient
	PolicyOID  []int             // optional requested TSA policy OID
	Header     map[string]string // optional extra request headers
}

// NewHTTPTSAClient returns an HTTPTSAClient for the given TSA endpoint URL.
func NewHTTPTSAClient(url string) *HTTPTSAClient { return &HTTPTSAClient{URL: url} }

// Timestamp implements TSAClient over HTTP (Content-Type application/timestamp-query).
func (c *HTTPTSAClient) Timestamp(ctx context.Context, input []byte, hash crypto.Hash) ([]byte, error) {
	opts := &timestamp.RequestOptions{Hash: hash, Certificates: true}
	if len(c.PolicyOID) > 0 {
		opts.TSAPolicyOID = c.PolicyOID
	}
	reqDER, err := timestamp.CreateRequest(bytes.NewReader(input), opts)
	if err != nil {
		return nil, fmt.Errorf("xmldsig: build timestamp request: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(reqDER))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/timestamp-query")
	for k, v := range c.Header {
		httpReq.Header.Set(k, v)
	}
	client := c.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("xmldsig: TSA request: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("xmldsig: TSA returned status %d", resp.StatusCode)
	}
	ts, err := timestamp.ParseResponse(body)
	if err != nil {
		return nil, fmt.Errorf("xmldsig: parse TSA response: %w", err)
	}
	return ts.RawToken, nil
}
