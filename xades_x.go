package xmldsig

import (
	"errors"

	"github.com/beevik/etree"
)

// XTimeStamp selects the XAdES-X timestamp variant (Extend LevelX, EN 319 132-1 §5.1.4 / §6).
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

// collectTimestampedProps concatenates the canonicalized octets of the UnsignedSignatureProperties
// children whose local name is in covered, in document order, stopping at beforeElem (exclusive;
// nil ⇒ all). This is the shared body of the X imprint construction (INV-TS-IMPRINT, §4).
func collectTimestampedProps(doc *etree.Document, usp, beforeElem *etree.Element, c14n AlgorithmID, prefixes, covered []string) ([]byte, error) {
	coveredSet := map[string]bool{}
	for _, c := range covered {
		coveredSet[c] = true
	}
	var buf []byte
	for _, child := range usp.ChildElements() {
		if beforeElem != nil && child == beforeElem {
			break
		}
		ns := child.NamespaceURI()
		if (ns == NamespaceXAdES || ns == NamespaceXAdES141) && coveredSet[child.Tag] {
			c, err := canonicalizeNodeSet(&nodeSet{doc: doc, apex: child}, c14n, prefixes)
			if err != nil {
				return nil, err
			}
			buf = append(buf, c...)
		}
	}
	return buf, nil
}

// sigAndRefsTimeStampInput builds the SigAndRefsTimeStamp(V2) imprint input (not-distributed,
// implicit mechanism): canonicalized ds:SignatureValue followed by the covered SignatureTimeStamp /
// *Refs properties (covered selects the V1 or V2 reference set).
func sigAndRefsTimeStampInput(doc *etree.Document, sig *Signature, usp, beforeElem *etree.Element, c14n AlgorithmID, prefixes, covered []string) ([]byte, error) {
	sv, err := signatureTimeStampInput(doc, sig, c14n, prefixes)
	if err != nil {
		return nil, err
	}
	rest, err := collectTimestampedProps(doc, usp, beforeElem, c14n, prefixes, covered)
	if err != nil {
		return nil, err
	}
	return append(sv, rest...), nil
}

// refsOnlyTimeStampInput builds the RefsOnlyTimeStamp(V2) imprint input: the covered *Refs properties.
func refsOnlyTimeStampInput(doc *etree.Document, usp, beforeElem *etree.Element, c14n AlgorithmID, prefixes, covered []string) ([]byte, error) {
	return collectTimestampedProps(doc, usp, beforeElem, c14n, prefixes, covered)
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
// SigAndRefsTimeStamp / RefsOnlyTimeStamp (TS 101 903 §7.5) or, with ExtendOptions.XUseV2, the V2
// forms SigAndRefsTimeStampV2 / RefsOnlyTimeStampV2 (EN 319 132-1 §A.1.5, xadesv141). The signature
// must already carry the references the chosen form covers (XAdES-C). Not-distributed (implicit) case.
func extendX(doc *etree.Document, sigEl, qp *etree.Element, opts ExtendOptions) error {
	if opts.TSA == nil {
		return errors.New("xmldsig: LevelX requires a TSA client (ExtendOptions.TSA)")
	}
	sig, err := ParseSignature(sigEl)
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
	if opts.XUseV2 {
		sigAndRefsName, refsOnlyName = "SigAndRefsTimeStampV2", "RefsOnlyTimeStampV2"
		sigAndRefs, refsOnly = sigAndRefsV2Covered, refsOnlyV2Covered
	}

	var input []byte
	name, covered := sigAndRefsName, sigAndRefs
	if opts.XTimeStamp == XRefsOnly {
		name, covered = refsOnlyName, refsOnly
		input, err = refsOnlyTimeStampInput(doc, usp, nil, c14n, nil, refsOnly)
	} else {
		input, err = sigAndRefsTimeStampInput(doc, sig, usp, nil, c14n, nil, sigAndRefs)
	}
	if err != nil {
		return err
	}
	// An X timestamp binds the certificate/revocation references (XAdES-X = C + this timestamp);
	// without them the imprint would cover no references (RefsOnly would be empty). Require C, with the
	// matching V1/V2 reference set.
	if !uspHasReferences(usp, covered) {
		return errors.New("xmldsig: LevelX requires certificate/revocation references (run LevelC first)")
	}

	token, err := opts.TSA.Timestamp(opts.ctx(), input, hash)
	if err != nil {
		return err
	}
	if opts.XUseV2 {
		usp.AddChild(buildXAdESTimeStampV141(name, c14n, token))
	} else {
		usp.AddChild(buildXAdESTimeStamp(name, nil, c14n, token))
	}
	return nil
}
