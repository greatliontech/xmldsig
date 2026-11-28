package xmldsig

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/beevik/etree"
	"golang.org/x/crypto/ocsp"
)

// TimeStampValidationDataInfo is a parsed xadesv141:TimeStampValidationData property: the
// certificate and revocation values supplied for validating the signature's electronic timestamps
// (EN 319 132-1 §5.5.1). Distinct from the B-LT CertificateValues/RevocationValues, which validate
// the SIGNING certificate.
type TimeStampValidationDataInfo struct {
	el           *etree.Element
	Certificates []*x509.Certificate
	CRLs         []*x509.RevocationList
	OCSPs        []*ocsp.Response
}

// extendLTA adds the XAdES B-LTA unsigned properties: an optional TimeStampValidationData carrying
// the timestamps' validation data, then an ArchiveTimeStamp over the whole signature
// (EN 319 132-1 §5.5.2). The validation data is added BEFORE the archive timestamp so the latter
// covers it (§5.5.2.2).
func extendLTA(doc *etree.Document, sigEl, qp *etree.Element, opts extendConfig) error {
	if opts.TSA == nil {
		return errors.New("xmldsig: ExtendLTA requires a non-nil TSA client")
	}
	sig, err := parseSignature(sigEl)
	if err != nil {
		return err
	}
	hash, err := opts.imprintHash()
	if err != nil {
		return err
	}
	c14n := opts.c14n()
	usp := ensureUnsignedSignatureProperties(qp)

	if vd := opts.TimeStampValidationData; vd != nil && !vd.empty() {
		tsvd, err := buildTimeStampValidationData(vd)
		if err != nil {
			return err
		}
		usp.AddChild(tsvd)
	}

	// §5.5.3: incorporate the RenewedDigestsV2 BEFORE the archive timestamp, so the archive timestamp
	// (which covers every current unsigned property) protects the recomputed digests too.
	if rd := opts.RenewManifestDigests; rd != nil {
		renewed, err := buildRenewedDigestsV2(doc, sigEl, rd)
		if err != nil {
			return err
		}
		usp.AddChild(renewed)
	}

	// beforeElem nil: the ArchiveTimeStamp is not yet incorporated, so cover every current unsigned
	// property (§5.5.2.3 NOTE 2).
	input, err := archiveTimeStampInputOpts(doc, sig, qp, usp, nil, c14n, nil, defaultIDAttrs, false)
	if err != nil {
		return err
	}
	token, err := opts.TSA.Timestamp(opts.ctx(), input, hash)
	if err != nil {
		return err
	}
	usp.AddChild(buildArchiveTimeStamp(c14n, token))
	return nil
}

// archiveTimeStampInput builds the ArchiveTimeStamp message imprint for the not-distributed case
// (EN 319 132-1 §5.5.2.3): the concatenation, in this exact order, of
//
//	(3) every ds:Reference in ds:SignedInfo (INCLUDING the SignedProperties reference), each
//	    dereferenced + transformed to its processed octets;
//	(4) the canonicalized ds:SignedInfo, ds:SignatureValue, and ds:KeyInfo (if present);
//	(5) every UnsignedSignatureProperties child that appears BEFORE beforeElem, canonicalized, in
//	    document order (beforeElem nil ⇒ all current children — generation, before the ATS exists);
//	(6) every ds:Object except the one carrying QualifyingProperties, canonicalized, in order.
//
// Canonicalization uses the ArchiveTimeStamp's algorithm (§4.5). beforeElem is the ArchiveTimeStamp
// being validated; using "children before it" makes a chain of archive timestamps monotone — each
// covers every property (and earlier archive timestamp) that precedes it.
func archiveTimeStampInput(doc *etree.Document, sig *Signature, qp, usp, beforeElem *etree.Element, c14n AlgorithmID, prefixes []string, idAttrs []IDAttr) ([]byte, error) {
	return archiveTimeStampInputOpts(doc, sig, qp, usp, beforeElem, c14n, prefixes, idAttrs, false)
}

func archiveTimeStampInputOpts(doc *etree.Document, sig *Signature, qp, usp, beforeElem *etree.Element, c14n AlgorithmID, prefixes []string, idAttrs []IDAttr, allowLegacy bool) ([]byte, error) {
	var buf []byte

	// (3) all references, including SignedProperties (unlike a data-object timestamp).
	for _, ref := range sig.SignedInfo.References {
		octets, err := referenceDigestInput(ref, doc, idAttrs)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: ArchiveTimeStamp reference %q: %w", ref.URI, err)
		}
		buf = append(buf, octets...)
	}

	// (4) SignedInfo, SignatureValue, KeyInfo (if present).
	keyInfo := childElem(sig.el, NamespaceDS, elemKeyInfo)
	for _, el := range []*etree.Element{sig.SignedInfo.el, sig.sigValueEl, keyInfo} {
		if el == nil {
			continue
		}
		c, err := canonicalizeNodeSet(&nodeSet{doc: doc, apex: el}, c14n, prefixes)
		if err != nil {
			return nil, err
		}
		buf = append(buf, c...)
	}

	// (5) the time-stamped unsigned signature properties. Two cases per the ArchiveTimeStamp being
	// validated (EN 319 132-1 §5.5.2.2 step 2):
	//   - DISTRIBUTED (§5.5.2.4): when the ArchiveTimeStamp carries Include elements, step 5 is driven
	//     by them — each Include references one time-stamped unsigned qualifying property (by a
	//     same-document #id), processed in order of appearance, wherever it lives in the document.
	//   - NOT-DISTRIBUTED (§5.5.2.3): the implicit mechanism — every unsigned signature property that
	//     appears before the ArchiveTimeStamp, in document order. Generation always builds this form
	//     (beforeElem nil ⇒ all current children); baseline signatures use direct incorporation and
	//     are therefore never distributed (EN 319 132-1 §6.3 NOTE 1).
	if includes := xadesChildrenOpts(beforeElem, "Include", allowLegacy); len(includes) > 0 {
		for _, inc := range includes {
			id, err := objectReferenceTarget(unprefixedAttr(inc, attrURI))
			if err != nil {
				return nil, fmt.Errorf("xmldsig: ArchiveTimeStamp Include: %w", err)
			}
			target, err := resolveID(doc.Root(), id, idAttrs)
			if err != nil {
				return nil, fmt.Errorf("xmldsig: ArchiveTimeStamp Include %q: %w", id, err)
			}
			if target == nil {
				// resolveID returns (nil, nil) when the Id matches no element; a dangling Include means
				// the referenced property is absent, so the imprint is undefined — fail, never fall back
				// to a nil apex (which would canonicalize the whole document).
				return nil, fmt.Errorf("xmldsig: ArchiveTimeStamp Include %q resolves to no element", id)
			}
			c, err := canonicalizeNodeSet(&nodeSet{doc: doc, apex: target}, c14n, prefixes)
			if err != nil {
				return nil, err
			}
			buf = append(buf, c...)
		}
	} else if usp != nil {
		for _, tok := range usp.Child {
			child, ok := tok.(*etree.Element)
			if !ok {
				continue
			}
			if beforeElem != nil && child == beforeElem {
				break
			}
			c, err := canonicalizeNodeSet(&nodeSet{doc: doc, apex: child}, c14n, prefixes)
			if err != nil {
				return nil, err
			}
			buf = append(buf, c...)
		}
	}

	// (6) every ds:Object except the one containing QualifyingProperties (it carries this very
	// timestamp; including it would be self-referential — covered instead via steps 3 and 5).
	for _, obj := range childElems(sig.el, NamespaceDS, elemObject) {
		if elementContains(obj, qp) {
			continue
		}
		c, err := canonicalizeNodeSet(&nodeSet{doc: doc, apex: obj}, c14n, prefixes)
		if err != nil {
			return nil, err
		}
		buf = append(buf, c...)
	}
	return buf, nil
}

// elementContains reports whether anc is el or an ancestor of el.
func elementContains(anc, el *etree.Element) bool {
	for p := el; p != nil; p = p.Parent() {
		if p == anc {
			return true
		}
	}
	return false
}

// buildArchiveTimeStamp builds a xadesv141:ArchiveTimeStamp (XAdESTimeStampType). The element is in
// the v1.4.1 namespace (declared inline); its CanonicalizationMethod (ds) and EncapsulatedTimeStamp
// (xades v1.3.2) children resolve against the prefixes bound on the enclosing QualifyingProperties.
func buildArchiveTimeStamp(c14n AlgorithmID, tokenDER []byte) *etree.Element {
	ats := etree.NewElement("xadesv141:ArchiveTimeStamp")
	ats.CreateAttr("xmlns:xadesv141", NamespaceXAdES141)
	ats.CreateElement("ds:CanonicalizationMethod").CreateAttr(attrAlgorithm, string(c14n))
	ats.CreateElement("xades:EncapsulatedTimeStamp").SetText(base64.StdEncoding.EncodeToString(tokenDER))
	return ats
}

// buildTimeStampValidationData builds a xadesv141:TimeStampValidationData (ValidationDataType): an
// optional CertificateValues and an optional RevocationValues (both v1.3.2 children), reusing the
// B-LT value builders. Malformed CRL/OCSP DER is rejected at build (INV-XADES-VALUE-WELLFORMED).
func buildTimeStampValidationData(vd *ValidationData) (*etree.Element, error) {
	tsvd := etree.NewElement("xadesv141:TimeStampValidationData")
	tsvd.CreateAttr("xmlns:xadesv141", NamespaceXAdES141)
	if len(vd.Certificates) > 0 {
		tsvd.AddChild(buildCertificateValues(vd.Certificates))
	}
	if len(vd.CRLs) > 0 || len(vd.OCSPResponses) > 0 {
		rv, err := buildRevocationValues(vd.CRLs, vd.OCSPResponses)
		if err != nil {
			return nil, err
		}
		tsvd.AddChild(rv)
	}
	return tsvd, nil
}

// parseTimeStampValidationData parses every xadesv141:TimeStampValidationData under the
// UnsignedSignatureProperties, enforcing INV-XADES-VALUE-WELLFORMED on the embedded values.
func parseTimeStampValidationData(usp *etree.Element) ([]*TimeStampValidationDataInfo, error) {
	return parseTimeStampValidationDataOpts(usp, false)
}

func parseTimeStampValidationDataOpts(usp *etree.Element, allowLegacy bool) ([]*TimeStampValidationDataInfo, error) {
	var out []*TimeStampValidationDataInfo
	for _, tsvd := range xadesChildrenOpts(usp, "TimeStampValidationData", allowLegacy) {
		certs, err := parseCertificateValuesOpts(tsvd, allowLegacy)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: TimeStampValidationData: %w", err)
		}
		crls, ocsps, err := parseRevocationValuesOpts(tsvd, allowLegacy)
		if err != nil {
			return nil, fmt.Errorf("xmldsig: TimeStampValidationData: %w", err)
		}
		out = append(out, &TimeStampValidationDataInfo{el: tsvd, Certificates: certs, CRLs: crls, OCSPs: ocsps})
	}
	return out, nil
}
