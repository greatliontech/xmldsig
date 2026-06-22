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

// The unsigned properties an X timestamp covers, by local name (in either XAdES namespace).
var (
	sigAndRefsCovered = []string{"SignatureTimeStamp", "CompleteCertificateRefs", "CompleteRevocationRefs", "AttributeCertificateRefs", "AttributeRevocationRefs"}
	refsOnlyCovered   = []string{"CompleteCertificateRefs", "CompleteRevocationRefs", "AttributeCertificateRefs", "AttributeRevocationRefs"}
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

// sigAndRefsTimeStampInput builds the SigAndRefsTimeStamp imprint input: canonicalized
// ds:SignatureValue followed by the covered SignatureTimeStamp / *Refs properties.
func sigAndRefsTimeStampInput(doc *etree.Document, sig *Signature, usp, beforeElem *etree.Element, c14n AlgorithmID, prefixes []string) ([]byte, error) {
	sv, err := signatureTimeStampInput(doc, sig, c14n, prefixes)
	if err != nil {
		return nil, err
	}
	rest, err := collectTimestampedProps(doc, usp, beforeElem, c14n, prefixes, sigAndRefsCovered)
	if err != nil {
		return nil, err
	}
	return append(sv, rest...), nil
}

// refsOnlyTimeStampInput builds the RefsOnlyTimeStamp imprint input: the covered *Refs properties.
func refsOnlyTimeStampInput(doc *etree.Document, usp, beforeElem *etree.Element, c14n AlgorithmID, prefixes []string) ([]byte, error) {
	return collectTimestampedProps(doc, usp, beforeElem, c14n, prefixes, refsOnlyCovered)
}

// uspHasReferences reports whether the UnsignedSignatureProperties carries any certificate or
// revocation reference (the data an X timestamp binds).
func uspHasReferences(usp *etree.Element) bool {
	for _, name := range refsOnlyCovered {
		if xadesChild(usp, name) != nil {
			return true
		}
	}
	return false
}

// extendX adds a SigAndRefsTimeStamp or RefsOnlyTimeStamp (XAdES-X, TS 101 903 §7.5). The
// signature must already carry the references it covers (XAdES-C).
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
	// An X timestamp binds the certificate/revocation references (XAdES-X = C + this timestamp);
	// without them the imprint would cover no references (RefsOnly would be empty). Require C.
	if !uspHasReferences(usp) {
		return errors.New("xmldsig: LevelX requires certificate/revocation references (run LevelC first)")
	}

	var input []byte
	name := "SigAndRefsTimeStamp"
	if opts.XTimeStamp == XRefsOnly {
		name = "RefsOnlyTimeStamp"
		input, err = refsOnlyTimeStampInput(doc, usp, nil, c14n, nil)
	} else {
		input, err = sigAndRefsTimeStampInput(doc, sig, usp, nil, c14n, nil)
	}
	if err != nil {
		return err
	}
	token, err := opts.TSA.Timestamp(opts.ctx(), input, hash)
	if err != nil {
		return err
	}
	usp.AddChild(buildXAdESTimeStamp(name, nil, c14n, token))
	return nil
}
