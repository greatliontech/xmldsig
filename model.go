package xmldsig

import "github.com/beevik/etree"

// NamespaceDS is the XML Signature core namespace. Its conventional prefix is "ds".
const NamespaceDS = "http://www.w3.org/2000/09/xmldsig#"

// Element and attribute local names in the ds namespace (docs/spec/core-signature.md §1).
const (
	elemSignature              = "Signature"
	elemSignedInfo             = "SignedInfo"
	elemCanonicalizationMethod = "CanonicalizationMethod"
	elemSignatureMethod        = "SignatureMethod"
	elemReference              = "Reference"
	elemTransforms             = "Transforms"
	elemTransform              = "Transform"
	elemDigestMethod           = "DigestMethod"
	elemDigestValue            = "DigestValue"
	elemSignatureValue         = "SignatureValue"
	elemKeyInfo                = "KeyInfo"
	elemObject                 = "Object"
	elemManifest               = "Manifest"
	elemSignatureProperties    = "SignatureProperties"
	elemSignatureProperty      = "SignatureProperty"

	attrAlgorithm = "Algorithm"
	attrURI       = "URI"
	attrType      = "Type"
	attrID        = "Id"
	attrMimeType  = "MimeType"
	attrEncoding  = "Encoding"
	attrTarget    = "Target"
)

// InclusiveNamespaces (exclusive c14n PrefixList) lives in the exclusive-c14n namespace.
const (
	namespaceExcC14N        = "http://www.w3.org/2001/10/xml-exc-c14n#"
	elemInclusiveNamespaces = "InclusiveNamespaces"
	attrPrefixList          = "PrefixList"
)

// Signature is a typed view of a ds:Signature element. Each node retains its underlying
// *etree.Element so that canonicalization operates on the exact source octets rather than a
// re-serialized copy.
type Signature struct {
	El             *etree.Element
	Id             string
	SignedInfo     *SignedInfo
	SignatureValue []byte // decoded from base64
	SigValueEl     *etree.Element
	SigValueId     string   // ds:SignatureValue/@Id, if present
	KeyInfo        *KeyInfo // nil if absent
	Objects        []*Object
}

// SignedInfo is a typed view of ds:SignedInfo — the element that is canonicalized and signed.
type SignedInfo struct {
	El                     *etree.Element
	Id                     string
	CanonicalizationMethod AlgorithmID
	C14NInclusivePrefixes  []string // PrefixList when the method is exclusive c14n
	SignatureMethod        AlgorithmID
	References             []*Reference
}

// Reference is a typed view of a ds:Reference.
type Reference struct {
	El           *etree.Element
	URI          string // value of the URI attribute when present
	HasURI       bool   // distinguishes URI="" (whole document) from an absent URI
	Id           string
	Type         string
	Transforms   []Transform
	DigestMethod AlgorithmID
	DigestValue  []byte // decoded from base64
}

// Transform is one ds:Transform in a Reference's transform chain.
type Transform struct {
	El                *etree.Element
	Algorithm         AlgorithmID
	InclusivePrefixes []string // PrefixList for the exclusive-c14n transform
}

// KeyInfo is a typed view of ds:KeyInfo. Its full content model is parsed in chunk 9; for
// now it retains the element and its Id.
type KeyInfo struct {
	El *etree.Element
	Id string
}

// Object is a typed view of a ds:Object. Its Manifests and SignatureProperties are the direct
// ds:Manifest / ds:SignatureProperties children it carries.
type Object struct {
	El                  *etree.Element
	Id                  string
	MimeType            string
	Encoding            string
	Manifests           []*Manifest
	SignatureProperties []*SignatureProperties
}

// Manifest is a typed view of a ds:Manifest. Its References are NOT verified by core
// validation (docs/spec/core-signature.md §8); the caller applies its own policy.
type Manifest struct {
	El         *etree.Element
	Id         string
	References []*Reference
}

// SignatureProperties is a typed view of a ds:SignatureProperties.
type SignatureProperties struct {
	El         *etree.Element
	Id         string
	Properties []*SignatureProperty
}

// SignatureProperty is a typed view of a ds:SignatureProperty.
type SignatureProperty struct {
	El     *etree.Element
	Target string
	Id     string
}
