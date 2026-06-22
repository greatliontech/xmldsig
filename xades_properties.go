package xmldsig

import (
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/beevik/etree"
)

// SignaturePolicy configures the xades:SignaturePolicyIdentifier of an EPES signature
// (docs/spec/xades.md §2). Either Implied (the empty SignaturePolicyImplied) or an explicit
// policy identified by Identifier and committed to via its digest.
type SignaturePolicy struct {
	Implied bool // emit SignaturePolicyImplied; the explicit fields below are ignored

	Identifier   string          // SigPolicyId/Identifier (an OID or URI); required when not Implied
	Description  string          // optional SigPolicyId/Description
	Transforms   []TransformSpec // optional ds:Transforms applied to the policy document before hashing
	DigestMethod AlgorithmID     // SigPolicyHash digest method; required when not Implied
	DigestValue  []byte          // SigPolicyHash over the (transformed) policy document; required when not Implied
	SPURI        string          // optional SigPolicyQualifier/SPURI (where to obtain the policy)
}

func (sp *SignaturePolicy) validate() error {
	if sp.Implied {
		return nil
	}
	if sp.Identifier == "" {
		return errors.New("xmldsig: explicit SignaturePolicy requires an Identifier")
	}
	if sp.DigestMethod == "" || len(sp.DigestValue) == 0 {
		return errors.New("xmldsig: explicit SignaturePolicy requires SigPolicyHash (DigestMethod + DigestValue)")
	}
	return nil
}

// DataObjectFormat is a xades:DataObjectFormat: format metadata about one signed data object,
// identified by ObjectReference (which must be "#" + the Id of a ds:Reference).
type DataObjectFormat struct {
	ObjectReference  string // "#refId" pointing at a ds:Reference; required
	Description      string
	ObjectIdentifier string // optional OID/URI
	MimeType         string
	Encoding         string
}

// CommitmentType is a xades:CommitmentTypeIndication: the commitment the signer makes about
// the referenced data objects (or all of them).
type CommitmentType struct {
	Identifier       string   // CommitmentTypeId/Identifier (an OID/URI); required
	Description      string   // optional
	ObjectReferences []string // "#refId" list; empty ⇒ AllSignedDataObjects
}

// buildSignaturePolicyIdentifier constructs the xades:SignaturePolicyIdentifier element.
func buildSignaturePolicyIdentifier(sp *SignaturePolicy) (*etree.Element, error) {
	if err := sp.validate(); err != nil {
		return nil, err
	}
	spi := etree.NewElement("xades:SignaturePolicyIdentifier")
	if sp.Implied {
		spi.CreateElement("xades:SignaturePolicyImplied")
		return spi, nil
	}
	id := spi.CreateElement("xades:SignaturePolicyId")
	sigPolID := id.CreateElement("xades:SigPolicyId")
	sigPolID.CreateElement("xades:Identifier").SetText(sp.Identifier)
	if sp.Description != "" {
		sigPolID.CreateElement("xades:Description").SetText(sp.Description)
	}
	// ds:Transforms (optional) sit between SigPolicyId and SigPolicyHash: they describe how the
	// policy document is transformed before being hashed into SigPolicyHash.
	if len(sp.Transforms) > 0 {
		id.AddChild(buildTransformsElement(sp.Transforms))
	}
	hash := id.CreateElement("xades:SigPolicyHash")
	hash.CreateElement("ds:DigestMethod").CreateAttr(attrAlgorithm, string(sp.DigestMethod))
	hash.CreateElement("ds:DigestValue").SetText(base64.StdEncoding.EncodeToString(sp.DigestValue))
	if sp.SPURI != "" {
		quals := id.CreateElement("xades:SigPolicyQualifiers")
		quals.CreateElement("xades:SigPolicyQualifier").CreateElement("xades:SPURI").SetText(sp.SPURI)
	}
	return spi, nil
}

// buildTransformsElement constructs a ds:Transforms element from a transform-spec list.
func buildTransformsElement(specs []TransformSpec) *etree.Element {
	ts := etree.NewElement("ds:Transforms")
	for _, t := range specs {
		te := ts.CreateElement("ds:Transform")
		te.CreateAttr(attrAlgorithm, string(t.Algorithm))
		addInclusiveNamespaces(te, t.Algorithm, t.InclusivePrefixes)
	}
	return ts
}

// buildDataObjectFormat constructs a xades:DataObjectFormat element (XSD child order:
// Description?, ObjectIdentifier?, MimeType, Encoding?). MimeType is required (ETSI baseline:
// a DataObjectFormat must carry the data object's MIME type).
func buildDataObjectFormat(d DataObjectFormat) (*etree.Element, error) {
	if d.ObjectReference == "" {
		return nil, errors.New("xmldsig: DataObjectFormat requires an ObjectReference")
	}
	if d.MimeType == "" {
		return nil, errors.New("xmldsig: DataObjectFormat requires a MimeType")
	}
	dof := etree.NewElement("xades:DataObjectFormat")
	dof.CreateAttr("ObjectReference", d.ObjectReference)
	if d.Description != "" {
		dof.CreateElement("xades:Description").SetText(d.Description)
	}
	if d.ObjectIdentifier != "" {
		dof.CreateElement("xades:ObjectIdentifier").CreateElement("xades:Identifier").SetText(d.ObjectIdentifier)
	}
	dof.CreateElement("xades:MimeType").SetText(d.MimeType) // required (guarded above)
	if d.Encoding != "" {
		dof.CreateElement("xades:Encoding").SetText(d.Encoding)
	}
	return dof, nil
}

// buildCommitmentTypeIndication constructs a xades:CommitmentTypeIndication element.
func buildCommitmentTypeIndication(c CommitmentType) (*etree.Element, error) {
	if c.Identifier == "" {
		return nil, errors.New("xmldsig: CommitmentTypeIndication requires an Identifier")
	}
	cti := etree.NewElement("xades:CommitmentTypeIndication")
	ctid := cti.CreateElement("xades:CommitmentTypeId")
	ctid.CreateElement("xades:Identifier").SetText(c.Identifier)
	if c.Description != "" {
		ctid.CreateElement("xades:Description").SetText(c.Description)
	}
	if len(c.ObjectReferences) == 0 {
		cti.CreateElement("xades:AllSignedDataObjects")
	} else {
		for _, ref := range c.ObjectReferences {
			cti.CreateElement("xades:ObjectReference").SetText(ref)
		}
	}
	return cti, nil
}

// buildSignedDataObjectProperties constructs the xades:SignedDataObjectProperties element, or
// returns (nil, nil) when there is nothing to emit.
func buildSignedDataObjectProperties(cfg config) (*etree.Element, error) {
	xp := cfg.xades
	if len(xp.DataObjectFormats) == 0 && len(xp.CommitmentTypes) == 0 && len(xp.DataObjectTimeStamps) == 0 {
		return nil, nil
	}
	sdop := etree.NewElement("xades:SignedDataObjectProperties")
	for _, d := range xp.DataObjectFormats {
		el, err := buildDataObjectFormat(d)
		if err != nil {
			return nil, err
		}
		sdop.AddChild(el)
	}
	for _, c := range xp.CommitmentTypes {
		el, err := buildCommitmentTypeIndication(c)
		if err != nil {
			return nil, err
		}
		sdop.AddChild(el)
	}
	return sdop, nil
}

// objectReferenceTarget strips the leading '#' of an ObjectReference, erroring if absent.
func objectReferenceTarget(ref string) (string, error) {
	if len(ref) < 2 || ref[0] != '#' {
		return "", fmt.Errorf("xmldsig: ObjectReference %q is not a same-document #id reference", ref)
	}
	return ref[1:], nil
}
