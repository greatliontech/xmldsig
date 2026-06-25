package xmldsig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/beevik/etree"
)

// KeyInfoMode selects what a generated ds:KeyInfo contains.
type KeyInfoMode int

const (
	// KeyInfoAuto includes the certificate chain as X509Data when Certs is set, else nothing.
	KeyInfoAuto KeyInfoMode = iota
	// KeyInfoNone omits ds:KeyInfo entirely.
	KeyInfoNone
	// KeyInfoX509Certificate includes the certificate chain as ds:X509Data/ds:X509Certificate.
	KeyInfoX509Certificate
	// KeyInfoKeyValue includes only the raw public key as ds:KeyValue (RSA/EC).
	KeyInfoKeyValue
	// KeyInfoX509AndKeyValue includes both the certificate chain and the raw public key.
	KeyInfoX509AndKeyValue
)

// Signer holds the key, certificate chain, and algorithm configuration for producing
// signatures; it is reused across documents. Zero-valued algorithm fields take secure
// defaults (exclusive c14n for SignedInfo, SHA-256 digests, a signature method derived from
// the key). Set XAdES to produce a XAdES-BES/EPES signature (signed qualifying properties); the
// unsigned XAdES levels are added post-signing by the Extend* functions.
type Signer struct {
	Key   crypto.PrivateKey   // RSA, ECDSA, or Ed25519 private key
	Certs []*x509.Certificate // leaf certificate first; optional for plain XML-DSig

	SignatureMethod   AlgorithmID // default derived from Key
	Canonicalization  AlgorithmID // SignedInfo c14n; default exclusive c14n
	InclusivePrefixes []string    // PrefixList; applied only when Canonicalization is exclusive c14n
	DigestMethod      AlgorithmID // default per-reference digest; default SHA-256
	KeyInfo           KeyInfoMode // default KeyInfoAuto

	// XAdES, when non-nil, produces a XAdES-BES/EPES signature: the signed qualifying
	// properties are woven into the same SignedInfo. Requires Certs. Nil ⇒ plain XML-DSig.
	XAdES *XAdESProperties
	// TSA timestamps signed data objects (XAdES.DataObjectTimeStamps) at signing time.
	TSA TSAClient
}

// RefSpec describes one data object to sign.
type RefSpec struct {
	URI          string          // "" whole document, "#id" same-document
	Transforms   []TransformSpec // ordered transform chain
	DigestMethod AlgorithmID     // default = Signer.DigestMethod
	Type         string          // optional ds:Reference/@Type
	Id           string          // optional ds:Reference/@Id
}

// TransformSpec is one transform in a reference's chain.
type TransformSpec struct {
	Algorithm         AlgorithmID
	InclusivePrefixes []string // PrefixList for the exclusive-c14n transform
}

// Request fully describes a signature for the general Sign entry point.
type Request struct {
	Id         string         // ds:Signature/@Id (optional)
	References []RefSpec      // at least one
	Objects    []*Element     // ds:Object payloads to embed (e.g. enveloping data, XAdES props)
	Manifests  []ManifestSpec // signed ds:Manifest objects (each indirectly signed via a Manifest reference)
	Parent     *Element       // element to append the Signature to; nil => document root
}

// signRequest is the internal, etree-typed twin of Request the signing builders operate on; the
// public Sign translates Request into it at the boundary.
type signRequest struct {
	id         string
	references []RefSpec
	objects    []*etree.Element
	manifests  []ManifestSpec
	parent     *etree.Element
}

// ManifestSpec describes a ds:Manifest to embed and sign indirectly: the signer builds a
// ds:Object/ds:Manifest holding the inner References (digested over their — typically detached —
// data objects) and adds one SignedInfo Reference of Type ManifestReferenceType pointing at the
// Manifest, so the signature covers the manifest element (and thereby its reference digests), while
// core validation does not itself verify the manifest's inner references (xmldsig-core1 §5.1) — the
// relying application applies its own policy to them.
type ManifestSpec struct {
	Id           string      // ds:Manifest/@Id; the SignedInfo Reference points at "#Id" (required)
	References   []RefSpec   // the manifest's inner references (to the detached data objects)
	DigestMethod AlgorithmID // digest for the SignedInfo Reference to the manifest; default Signer.DigestMethod
}

type config struct {
	key               crypto.PrivateKey
	certs             []*x509.Certificate
	signatureMethod   AlgorithmID
	canonicalization  AlgorithmID
	inclusivePrefixes []string
	digestMethod      AlgorithmID
	keyInfo           KeyInfoMode
	xades             *XAdESProperties
	tsa               TSAClient
}

func (s *Signer) config() (config, error) {
	c := config{
		key:               s.Key,
		certs:             s.Certs,
		signatureMethod:   s.SignatureMethod,
		canonicalization:  s.Canonicalization,
		inclusivePrefixes: s.InclusivePrefixes,
		digestMethod:      s.DigestMethod,
		keyInfo:           s.KeyInfo,
		xades:             s.XAdES,
		tsa:               s.TSA,
	}
	if c.key == nil {
		return c, errors.New("xmldsig: Signer.Key is nil")
	}
	if c.signatureMethod == "" {
		m, err := defaultSignatureMethod(c.key)
		if err != nil {
			return c, err
		}
		c.signatureMethod = m
	}
	if c.canonicalization == "" {
		c.canonicalization = AlgExcC14N
	}
	if c.digestMethod == "" {
		c.digestMethod = AlgSHA256
	}
	if len(c.certs) > 0 {
		if err := checkCertKeyMatch(c.certs[0], c.key); err != nil {
			return c, err
		}
	}
	if c.keyInfo == KeyInfoAuto {
		if len(c.certs) > 0 {
			c.keyInfo = KeyInfoX509Certificate
		} else {
			c.keyInfo = KeyInfoNone
		}
	}
	if c.keyInfo == KeyInfoKeyValue && !hasKeyValueEncoding(publicKeyOf(c.key)) {
		return c, fmt.Errorf("xmldsig: key type %T has no ds:KeyValue encoding; use a certificate", c.key)
	}
	return c, nil
}

// hasKeyValueEncoding reports whether a public key can be expressed as a ds:KeyValue (RSA or EC).
func hasKeyValueEncoding(pub crypto.PublicKey) bool {
	switch pub.(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey:
		return true
	default:
		return false
	}
}

// publicKeyOf returns the public key for a private key implementing crypto.Signer.
func publicKeyOf(key crypto.PrivateKey) crypto.PublicKey {
	if s, ok := key.(crypto.Signer); ok {
		return s.Public()
	}
	return nil
}

// checkCertKeyMatch verifies that the leaf certificate's public key corresponds to the
// signing key, so the produced signature actually verifies against the embedded certificate.
func checkCertKeyMatch(cert *x509.Certificate, key crypto.PrivateKey) error {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return fmt.Errorf("xmldsig: signing key %T does not implement crypto.Signer", key)
	}
	pub, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return fmt.Errorf("xmldsig: certificate public key %T cannot be compared to the signing key", cert.PublicKey)
	}
	if !pub.Equal(signer.Public()) {
		return errors.New("xmldsig: leaf certificate public key does not match the signing key")
	}
	return nil
}

// defaultSignatureMethod derives a signature method URI from the private key type, pairing
// ECDSA curves with a matching SHA-2 digest.
func defaultSignatureMethod(key crypto.PrivateKey) (AlgorithmID, error) {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return AlgRSASHA256, nil
	case *ecdsa.PrivateKey:
		switch k.Curve {
		case elliptic.P384():
			return AlgECDSASHA384, nil
		case elliptic.P521():
			return AlgECDSASHA512, nil
		default:
			return AlgECDSASHA256, nil
		}
	case ed25519.PrivateKey:
		return AlgEd25519, nil
	default:
		return "", fmt.Errorf("xmldsig: unsupported private key type %T", key)
	}
}

// Sign builds a ds:Signature for req, appends it under req.Parent (or the document root),
// fills every reference digest and the signature value, and returns the Signature element.
// The document is mutated in place; serialize it to emit the signed XML.
func (s *Signer) Sign(doc *Document, req *Request) (*Element, error) {
	el, err := s.sign(etreeDoc(doc), &signRequest{
		id:         req.Id,
		references: req.References,
		objects:    etreeEls(req.Objects),
		manifests:  req.Manifests,
		parent:     etreeEl(req.Parent),
	})
	if err != nil {
		return nil, err
	}
	return wrapEl(el), nil
}

// sign is the etree-level core of Sign, reused by the SignEnveloped/SignDetached/SignEnveloping and
// CounterSign convenience entry points.
func (s *Signer) sign(doc *etree.Document, req *signRequest) (*etree.Element, error) {
	cfg, err := s.config()
	if err != nil {
		return nil, err
	}
	if len(req.references) == 0 && len(req.manifests) == 0 {
		return nil, errors.New("xmldsig: request has no references")
	}
	if cfg.xades != nil {
		// Augment a copy so the caller's request is never mutated (it stays reusable).
		working := *req
		working.references = append([]RefSpec(nil), req.references...)
		working.objects = append([]*etree.Element(nil), req.objects...)
		if err := augmentRequestForXAdES(cfg, &working); err != nil {
			return nil, err
		}
		req = &working
	}
	parent := req.parent
	if parent == nil {
		parent = doc.Root()
		if parent == nil {
			return nil, errors.New("xmldsig: document has no root element")
		}
	}
	sigEl := buildSignatureSkeleton(cfg, req)
	parent.AddChild(sigEl)
	if err := s.signInPlace(doc, sigEl, cfg); err != nil {
		parent.RemoveChild(sigEl)
		return nil, err
	}
	return sigEl, nil
}

// SignEnveloped signs target (or, when target is the document root, the whole document) and
// appends the Signature as the last child of target, using the enveloped-signature transform
// plus the signer's canonicalization.
//
// Note: a whole-document enveloped signature (URI="") digests everything except its own
// Signature. Adding a second whole-document enveloped signature afterwards therefore changes
// the first signature's digest input and invalidates it. For multiple signatures, sign
// distinct elements by Id or use detached signatures.
func (s *Signer) SignEnveloped(doc *Document, target *Element) (*Element, error) {
	cfg, err := s.config()
	if err != nil {
		return nil, err
	}
	edoc, etarget := etreeDoc(doc), etreeEl(target)
	uri := ""
	if etarget != edoc.Root() {
		id := etarget.SelectAttrValue(attrID, "")
		if id == "" {
			return nil, errors.New("xmldsig: enveloped target needs an Id, or sign the document root with URI=\"\"")
		}
		uri = "#" + id
	}
	ref := RefSpec{
		URI: uri,
		Transforms: []TransformSpec{
			{Algorithm: AlgEnvelopedSignature},
			{Algorithm: cfg.canonicalization, InclusivePrefixes: cfg.inclusivePrefixes},
		},
		DigestMethod: cfg.digestMethod,
	}
	el, err := s.sign(edoc, &signRequest{references: []RefSpec{ref}, parent: etarget})
	if err != nil {
		return nil, err
	}
	return wrapEl(el), nil
}

// SignDetached signs the given references (typically same-document "#id" siblings) and places
// the Signature at the document root. Each reference defaults to the signer's canonicalization
// transform and digest method when unset.
func (s *Signer) SignDetached(doc *Document, refs ...RefSpec) (*Element, error) {
	cfg, err := s.config()
	if err != nil {
		return nil, err
	}
	if len(refs) == 0 {
		return nil, errors.New("xmldsig: SignDetached requires at least one reference")
	}
	for i := range refs {
		if refs[i].DigestMethod == "" {
			refs[i].DigestMethod = cfg.digestMethod
		}
		if len(refs[i].Transforms) == 0 {
			refs[i].Transforms = []TransformSpec{{Algorithm: cfg.canonicalization, InclusivePrefixes: cfg.inclusivePrefixes}}
		}
	}
	edoc := etreeDoc(doc)
	el, err := s.sign(edoc, &signRequest{references: refs, parent: edoc.Root()})
	if err != nil {
		return nil, err
	}
	return wrapEl(el), nil
}

// SignEnveloping wraps data in a ds:Object inside a new enveloping Signature (the Signature is the
// document root), signs the Object, and returns the new self-contained document; its Root is the
// Signature.
func (s *Signer) SignEnveloping(data *Element) (*Document, error) {
	cfg, err := s.config()
	if err != nil {
		return nil, err
	}
	objID := genID("object")
	obj := etree.NewElement("Object")
	obj.Space = "ds"
	obj.CreateAttr(attrID, objID)
	obj.AddChild(etreeEl(data).Copy())

	ref := RefSpec{
		URI:          "#" + objID,
		Transforms:   []TransformSpec{{Algorithm: cfg.canonicalization, InclusivePrefixes: cfg.inclusivePrefixes}},
		DigestMethod: cfg.digestMethod,
		Type:         string(refTypeObject),
	}
	req := &signRequest{references: []RefSpec{ref}, objects: []*etree.Element{obj}}
	if cfg.xades != nil {
		if err := augmentRequestForXAdES(cfg, req); err != nil {
			return nil, err
		}
	}
	sigEl := buildSignatureSkeleton(cfg, req)
	doc := etree.NewDocument()
	doc.SetRoot(sigEl)
	if err := s.signInPlace(doc, sigEl, cfg); err != nil {
		return nil, err
	}
	return wrapDoc(doc), nil
}

const refTypeObject AlgorithmID = "http://www.w3.org/2000/09/xmldsig#Object"

// signInPlace fills the digests of an already-placed Signature's references, then
// canonicalizes its SignedInfo and signs it (INV-SIGNEDINFO-C14N-BEFORE-VERIFY).
func (s *Signer) signInPlace(doc *etree.Document, sigEl *etree.Element, cfg config) error {
	// Signed data-object timestamps must be inserted before digesting (they live inside the
	// signed SignedProperties) and computed after the references are in the tree.
	if err := addDataObjectTimeStamps(doc, sigEl, cfg); err != nil {
		return err
	}
	if err := fillDigests(doc, sigEl); err != nil {
		return err
	}
	return fillSignatureValue(doc, sigEl, cfg)
}

func fillDigests(doc *etree.Document, sigEl *etree.Element) error {
	// Fill every ds:Manifest's inner reference digests BEFORE the SignedInfo references, so the
	// SignedInfo Manifest reference digests a complete manifest element.
	for _, obj := range childElems(sigEl, NamespaceDS, elemObject) {
		for _, mani := range childElems(obj, NamespaceDS, elemManifest) {
			if err := fillReferenceDigests(doc, mani); err != nil {
				return err
			}
		}
	}
	return fillReferenceDigests(doc, childElem(sigEl, NamespaceDS, elemSignedInfo))
}

// fillReferenceDigests computes and writes the DigestValue of every direct ds:Reference child of
// container (a ds:SignedInfo or a ds:Manifest).
func fillReferenceDigests(doc *etree.Document, container *etree.Element) error {
	for _, refEl := range childElems(container, NamespaceDS, elemReference) {
		ref, err := parseReference(refEl)
		if err != nil {
			return err
		}
		input, err := referenceDigestInput(ref, doc, defaultIDAttrs)
		if err != nil {
			return fmt.Errorf("xmldsig: reference %q: %w", ref.URI, err)
		}
		sum, err := digest(ref.DigestMethod, input)
		if err != nil {
			return err
		}
		childElem(refEl, NamespaceDS, elemDigestValue).SetText(base64.StdEncoding.EncodeToString(sum))
	}
	return nil
}

func fillSignatureValue(doc *etree.Document, sigEl *etree.Element, cfg config) error {
	si := childElem(sigEl, NamespaceDS, elemSignedInfo)
	c14n, err := canonicalizeNodeSet(&nodeSet{doc: doc, apex: si}, cfg.canonicalization, cfg.inclusivePrefixes)
	if err != nil {
		return err
	}
	sigValue, err := signValue(cfg.signatureMethod, cfg.key, c14n)
	if err != nil {
		return err
	}
	childElem(sigEl, NamespaceDS, elemSignatureValue).SetText(base64.StdEncoding.EncodeToString(sigValue))
	return nil
}

// buildSignatureSkeleton constructs the ds:Signature element with placeholder DigestValue and
// SignatureValue, ready for signInPlace to fill once it is positioned in the tree.
func buildSignatureSkeleton(cfg config, req *signRequest) *etree.Element {
	sig := etree.NewElement("Signature")
	sig.Space = "ds"
	sig.CreateAttr("xmlns:ds", NamespaceDS)
	if req.id != "" {
		sig.CreateAttr(attrID, req.id)
	}

	si := sig.CreateElement("ds:SignedInfo")
	cm := si.CreateElement("ds:CanonicalizationMethod")
	cm.CreateAttr(attrAlgorithm, string(cfg.canonicalization))
	addInclusiveNamespaces(cm, cfg.canonicalization, cfg.inclusivePrefixes)
	sm := si.CreateElement("ds:SignatureMethod")
	sm.CreateAttr(attrAlgorithm, string(cfg.signatureMethod))

	for _, r := range req.references {
		buildReferenceElement(si, r, cfg.digestMethod)
	}
	// Each signed Manifest contributes one SignedInfo Reference (of Type ManifestReferenceType,
	// pointing at the manifest) so the signature covers the manifest element and its inner reference
	// digests; the ds:Object/ds:Manifest itself is appended below.
	manifestObjects := make([]*etree.Element, 0, len(req.manifests))
	for _, m := range req.manifests {
		buildReferenceElement(si, RefSpec{URI: "#" + m.Id, Type: ManifestReferenceType, DigestMethod: m.DigestMethod}, cfg.digestMethod)
		obj := etree.NewElement("ds:Object")
		mani := obj.CreateElement("ds:Manifest")
		mani.CreateAttr(attrID, m.Id)
		for _, r := range m.References {
			buildReferenceElement(mani, r, cfg.digestMethod)
		}
		manifestObjects = append(manifestObjects, obj)
	}

	sig.CreateElement("ds:SignatureValue")

	emitX509 := (cfg.keyInfo == KeyInfoX509Certificate || cfg.keyInfo == KeyInfoX509AndKeyValue) && len(cfg.certs) > 0
	emitKeyValue := cfg.keyInfo == KeyInfoKeyValue || cfg.keyInfo == KeyInfoX509AndKeyValue
	if emitX509 || emitKeyValue {
		ki := sig.CreateElement("ds:KeyInfo")
		if emitX509 {
			x509Data := ki.CreateElement("ds:X509Data")
			for _, cert := range cfg.certs {
				x509Data.CreateElement("ds:X509Certificate").SetText(base64.StdEncoding.EncodeToString(cert.Raw))
			}
		}
		if emitKeyValue {
			if pub := publicKeyOf(cfg.key); pub != nil {
				if kv := buildKeyValueElement(pub); kv != nil {
					ki.CreateElement("ds:KeyValue").AddChild(kv)
				}
			}
		}
	}

	for _, obj := range req.objects {
		sig.AddChild(obj)
	}
	for _, obj := range manifestObjects {
		sig.AddChild(obj)
	}
	return sig
}

// buildReferenceElement appends a ds:Reference skeleton (placeholder DigestValue) under parent.
// Used for both SignedInfo references and a ds:Manifest's inner references.
func buildReferenceElement(parent *etree.Element, r RefSpec, defaultDigest AlgorithmID) {
	refEl := parent.CreateElement("ds:Reference")
	if r.Id != "" {
		refEl.CreateAttr(attrID, r.Id)
	}
	refEl.CreateAttr(attrURI, r.URI)
	if r.Type != "" {
		refEl.CreateAttr(attrType, r.Type)
	}
	if len(r.Transforms) > 0 {
		ts := refEl.CreateElement("ds:Transforms")
		for _, t := range r.Transforms {
			te := ts.CreateElement("ds:Transform")
			te.CreateAttr(attrAlgorithm, string(t.Algorithm))
			addInclusiveNamespaces(te, t.Algorithm, t.InclusivePrefixes)
		}
	}
	dm := refEl.CreateElement("ds:DigestMethod")
	digestMethod := r.DigestMethod
	if digestMethod == "" {
		digestMethod = defaultDigest
	}
	dm.CreateAttr(attrAlgorithm, string(digestMethod))
	refEl.CreateElement("ds:DigestValue")
}

// addInclusiveNamespaces appends an exclusive-c14n InclusiveNamespaces PrefixList element when
// the algorithm is exclusive c14n and a prefix list is given.
func addInclusiveNamespaces(parent *etree.Element, alg AlgorithmID, prefixes []string) {
	if len(prefixes) == 0 || (alg != AlgExcC14N && alg != AlgExcC14NWithComments) {
		return
	}
	in := parent.CreateElement("ec:InclusiveNamespaces")
	in.CreateAttr("xmlns:ec", namespaceExcC14N)
	in.CreateAttr(attrPrefixList, strings.Join(prefixes, " "))
}

// genID returns a short unique identifier with the given prefix.
func genID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + "-" + hex.EncodeToString(b[:])
}
