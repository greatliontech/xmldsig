package xmldsig

import (
	"errors"
	"fmt"

	"github.com/beevik/etree"
)

// XTimeStamp selects the XAdES-X timestamp variant (ExtendX, EN 319 132-1 §5.1.4 / §6).
type XTimeStamp int

const (
	// XSigAndRefs is a SigAndRefsTimeStamp (type 1): over ds:SignatureValue, the
	// SignatureTimeStamps, and the certificate/revocation references.
	XSigAndRefs XTimeStamp = iota
	// XRefsOnly is a RefsOnlyTimeStamp (type 2): over the certificate/revocation references only.
	XRefsOnly
)

// The unsigned properties an X timestamp covers, by local name (in either XAdES namespace). The V1
// forms (TS 101 903) cover the V1 reference properties; the V2 forms (EN 319 132-1 §A.1.5) cover the
// V2 reference properties (CompleteCertificateRefsV2 / AttributeCertificateRefsV2). The revocation
// references (CompleteRevocationRefs / AttributeRevocationRefs) have no V2 form and are shared.
var (
	sigAndRefsCovered   = []string{"SignatureTimeStamp", "CompleteCertificateRefs", "CompleteRevocationRefs", "AttributeCertificateRefs", "AttributeRevocationRefs"}
	refsOnlyCovered     = []string{"CompleteCertificateRefs", "CompleteRevocationRefs", "AttributeCertificateRefs", "AttributeRevocationRefs"}
	sigAndRefsV2Covered = []string{"SignatureTimeStamp", "CompleteCertificateRefsV2", "CompleteRevocationRefs", "AttributeCertificateRefsV2", "AttributeRevocationRefs"}
	refsOnlyV2Covered   = []string{"CompleteCertificateRefsV2", "CompleteRevocationRefs", "AttributeCertificateRefsV2", "AttributeRevocationRefs"}
)

// collectTimestampedProps concatenates the canonicalized octets of the timestamped reference
// properties (INV-TS-IMPRINT, §4). Two cases by the X-timestamp being validated (beforeElem):
//   - DISTRIBUTED (§A.1.5.1.3 / §A.1.5.2.3): when the X-timestamp carries Include elements, the
//     collection is driven by them — each Include references one covered unsigned property by #id,
//     processed in order of appearance, wherever it lives.
//   - NOT-DISTRIBUTED (§A.1.5.1.2 / §A.1.5.2.2): the implicit mechanism — the UnsignedSignatureProperties
//     children whose local name is in covered, in document order, stopping before beforeElem (nil ⇒
//     all). Generation always builds this form.
func collectTimestampedProps(doc *etree.Document, usp, beforeElem *etree.Element, c14n AlgorithmID, prefixes, covered []string, idAttrs []IDAttr) ([]byte, error) {
	return collectTimestampedPropsOpts(doc, usp, beforeElem, c14n, prefixes, covered, idAttrs, false)
}

func collectTimestampedPropsOpts(doc *etree.Document, usp, beforeElem *etree.Element, c14n AlgorithmID, prefixes, covered []string, idAttrs []IDAttr, allowLegacy bool) ([]byte, error) {
	var buf []byte
	if includes := xadesChildrenOpts(beforeElem, "Include", allowLegacy); len(includes) > 0 {
		for _, inc := range includes {
			id, err := objectReferenceTarget(unprefixedAttr(inc, attrURI))
			if err != nil {
				return nil, fmt.Errorf("xmldsig: X-timestamp Include: %w", err)
			}
			target, err := resolveID(doc.Root(), id, idAttrs)
			if err != nil {
				return nil, fmt.Errorf("xmldsig: X-timestamp Include %q: %w", id, err)
			}
			if target == nil {
				return nil, fmt.Errorf("xmldsig: X-timestamp Include %q resolves to no element", id)
			}
			c, err := canonicalizeNodeSet(&nodeSet{doc: doc, apex: target}, c14n, prefixes)
			if err != nil {
				return nil, err
			}
			buf = append(buf, c...)
		}
		return buf, nil
	}
	coveredSet := map[string]bool{}
	for _, c := range covered {
		coveredSet[c] = true
	}
	if usp != nil {
		for _, tok := range usp.Child {
			child, ok := tok.(*etree.Element)
			if !ok {
				continue
			}
			if beforeElem != nil && child == beforeElem {
				break
			}
			if isXAdESNamespace(child.NamespaceURI(), allowLegacy) && coveredSet[child.Tag] {
				c, err := canonicalizeNodeSet(&nodeSet{doc: doc, apex: child}, c14n, prefixes)
				if err != nil {
					return nil, err
				}
				buf = append(buf, c...)
			}
		}
	}
	return buf, nil
}

// sigAndRefsTimeStampInput builds the SigAndRefsTimeStamp(V2) imprint input (not-distributed,
// implicit mechanism): canonicalized ds:SignatureValue followed by the covered SignatureTimeStamp /
// *Refs properties (covered selects the V1 or V2 reference set).
func sigAndRefsTimeStampInput(doc *etree.Document, sig *Signature, usp, beforeElem *etree.Element, c14n AlgorithmID, prefixes, covered []string, idAttrs []IDAttr) ([]byte, error) {
	return sigAndRefsTimeStampInputOpts(doc, sig, usp, beforeElem, c14n, prefixes, covered, idAttrs, false)
}

func sigAndRefsTimeStampInputOpts(doc *etree.Document, sig *Signature, usp, beforeElem *etree.Element, c14n AlgorithmID, prefixes, covered []string, idAttrs []IDAttr, allowLegacy bool) ([]byte, error) {
	sv, err := signatureTimeStampInput(doc, sig, c14n, prefixes)
	if err != nil {
		return nil, err
	}
	rest, err := collectTimestampedPropsOpts(doc, usp, beforeElem, c14n, prefixes, covered, idAttrs, allowLegacy)
	if err != nil {
		return nil, err
	}
	return append(sv, rest...), nil
}

// refsOnlyTimeStampInput builds the RefsOnlyTimeStamp(V2) imprint input: the covered *Refs properties.
func refsOnlyTimeStampInput(doc *etree.Document, usp, beforeElem *etree.Element, c14n AlgorithmID, prefixes, covered []string, idAttrs []IDAttr) ([]byte, error) {
	return refsOnlyTimeStampInputOpts(doc, usp, beforeElem, c14n, prefixes, covered, idAttrs, false)
}

func refsOnlyTimeStampInputOpts(doc *etree.Document, usp, beforeElem *etree.Element, c14n AlgorithmID, prefixes, covered []string, idAttrs []IDAttr, allowLegacy bool) ([]byte, error) {
	return collectTimestampedPropsOpts(doc, usp, beforeElem, c14n, prefixes, covered, idAttrs, allowLegacy)
}

// uspHasReferences reports whether the UnsignedSignatureProperties carries any of the reference
// properties in covered (the data an X timestamp binds).
func uspHasReferences(usp *etree.Element, covered []string) bool {
	for _, name := range covered {
		if name != "SignatureTimeStamp" && xadesChild(usp, name) != nil {
			return true
		}
	}
	return false
}

// extendX adds an XAdES-X timestamp over the certificate/revocation references: the V1
// SigAndRefsTimeStamp / RefsOnlyTimeStamp (TS 101 903 §7.5) or, with ExtendXOptions.UseV2, the V2
// forms SigAndRefsTimeStampV2 / RefsOnlyTimeStampV2 (EN 319 132-1 §A.1.5, xadesv141). The signature
// must already carry the references the chosen form covers (XAdES-C). Not-distributed (implicit) case.
func extendX(doc *etree.Document, sigEl, qp *etree.Element, opts extendConfig) error {
	if opts.TSA == nil {
		return errors.New("xmldsig: ExtendX requires a non-nil TSA client")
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

	// Select the V1 (TS 101 903, xades namespace) or V2 (EN 319 132-1 §A.1.5, xadesv141 namespace)
	// forms and their covered reference set.
	sigAndRefsName, refsOnlyName := "SigAndRefsTimeStamp", "RefsOnlyTimeStamp"
	sigAndRefs, refsOnly := sigAndRefsCovered, refsOnlyCovered
	if opts.UseV2 {
		sigAndRefsName, refsOnlyName = "SigAndRefsTimeStampV2", "RefsOnlyTimeStampV2"
		sigAndRefs, refsOnly = sigAndRefsV2Covered, refsOnlyV2Covered
	}

	var input []byte
	name, covered := sigAndRefsName, sigAndRefs
	if opts.XTimeStamp == XRefsOnly {
		name, covered = refsOnlyName, refsOnly
		input, err = refsOnlyTimeStampInput(doc, usp, nil, c14n, nil, refsOnly, defaultIDAttrs)
	} else {
		input, err = sigAndRefsTimeStampInput(doc, sig, usp, nil, c14n, nil, sigAndRefs, defaultIDAttrs)
	}
	if err != nil {
		return err
	}
	// An X timestamp binds the certificate/revocation references (XAdES-X = C + this timestamp);
	// without them the imprint would cover no references (RefsOnly would be empty). Require C, with the
	// matching V1/V2 reference set.
	if !uspHasReferences(usp, covered) {
		return errors.New("xmldsig: ExtendX requires certificate/revocation references (run ExtendC first)")
	}

	token, err := opts.TSA.Timestamp(opts.ctx(), input, hash)
	if err != nil {
		return err
	}
	if opts.UseV2 {
		usp.AddChild(buildXAdESTimeStampV141(name, c14n, token))
	} else {
		usp.AddChild(buildXAdESTimeStamp(name, nil, c14n, token))
	}
	return nil
}
