package xmldsig

import (
	"fmt"
	"strings"

	"github.com/beevik/etree"
)

// BaselineLevel is one of the four ETSI EN 319 132-1 §6.1 XAdES baseline signature levels. The
// levels are cumulative in their mandatory content: each requires everything B-B requires plus its
// own additions.
type BaselineLevel int

const (
	BaselineBB   BaselineLevel = iota // B-B: signed (and some unsigned) qualifying properties at signing
	BaselineBT                        // B-T: a trusted token (SignatureTimeStamp) proving the signature existed
	BaselineBLT                       // B-LT: the validation material for long-term availability
	BaselineBLTA                      // B-LTA: archive timestamp(s) for long-term integrity
)

func (l BaselineLevel) String() string {
	switch l {
	case BaselineBB:
		return "B-B"
	case BaselineBT:
		return "B-T"
	case BaselineBLT:
		return "B-LT"
	case BaselineBLTA:
		return "B-LTA"
	default:
		return "unknown"
	}
}

// baselineCounts holds the number of occurrences of each structurally-checked Table 2 element,
// scoped to a single signature (direct children of the relevant containers — a CounterSignature's
// nested signature properties are not counted).
type baselineCounts struct {
	qualifyingProps                              int
	signedProps, signedSigProps, signedDataProps int
	unsignedProps, unsignedSigProps              int
	x509Data, reference, signedPropsRef          int
	// SignedSignatureProperties.
	signingTime, signingCertV2, signingCertV1   int
	signerRoleV1, signerRoleV2                  int
	sigProdPlaceV1, sigProdPlaceV2, sigPolicyID int
	// UnsignedSignatureProperties.
	signatureTimeStamp                          int
	certValues, revValues                       int
	attrAuthCertValues, attrRevValues, anyVData int
	completeCertRefsV1, completeCertRefsV2      int
	completeRevRefs                             int
	attrCertRefsV1, attrCertRefsV2, attrRevRefs int
	sigAndRefsV1, sigAndRefsV2                  int
	refsOnlyV1, refsOnlyV2                      int
	timeStampValidationData                     int
	archiveTS141, archiveTS132                  int
}

// countBaselineElements tallies the structurally-checked Table 2 elements of sigEl's XAdES
// signature. Returns ok=false when sigEl is not a XAdES signature (no QualifyingProperties).
func countBaselineElements(sigEl *etree.Element) (*baselineCounts, bool) {
	qps := findAllQualifyingPropertiesOpts(sigEl, false)
	if len(qps) == 0 {
		return nil, false
	}
	qp := qps[0]
	c := &baselineCounts{qualifyingProps: len(qps)}
	if ki := childElem(sigEl, NamespaceDS, elemKeyInfo); ki != nil {
		c.x509Data = len(childElems(ki, NamespaceDS, "X509Data"))
	}
	if si := childElem(sigEl, NamespaceDS, elemSignedInfo); si != nil {
		refs := childElems(si, NamespaceDS, elemReference)
		c.reference = len(refs)
		for _, r := range refs {
			if unprefixedAttr(r, attrType) == XAdESSignedPropertiesType {
				c.signedPropsRef++
			}
		}
	}
	sps := xadesChildren(qp, "SignedProperties")
	c.signedProps = len(sps)
	var sp *etree.Element
	if len(sps) > 0 {
		sp = sps[0]
		c.signedSigProps = len(xadesChildren(sp, "SignedSignatureProperties"))
		c.signedDataProps = len(xadesChildren(sp, "SignedDataObjectProperties"))
	}
	ssp := xadesChild(sp, "SignedSignatureProperties")
	c.signingTime = len(xadesChildren(ssp, "SigningTime"))
	c.signingCertV2 = len(xadesChildren(ssp, "SigningCertificateV2"))
	c.signingCertV1 = len(xadesChildren(ssp, "SigningCertificate"))
	c.signerRoleV1 = len(xadesChildren(ssp, "SignerRole"))
	c.signerRoleV2 = len(xadesChildren(ssp, "SignerRoleV2"))
	c.sigProdPlaceV1 = len(xadesChildren(ssp, "SignatureProductionPlace"))
	c.sigProdPlaceV2 = len(xadesChildren(ssp, "SignatureProductionPlaceV2"))
	c.sigPolicyID = len(xadesChildren(ssp, "SignaturePolicyIdentifier"))

	ups := xadesChildren(qp, "UnsignedProperties")
	c.unsignedProps = len(ups)
	var up *etree.Element
	if len(ups) > 0 {
		up = ups[0]
		c.unsignedSigProps = len(xadesChildren(up, "UnsignedSignatureProperties"))
	}
	usp := xadesChild(up, "UnsignedSignatureProperties")
	c.signatureTimeStamp = len(xadesChildren(usp, "SignatureTimeStamp"))
	c.certValues = len(xadesChildren(usp, "CertificateValues"))
	c.revValues = len(xadesChildren(usp, "RevocationValues"))
	c.attrAuthCertValues = len(xadesChildren(usp, "AttrAuthoritiesCertValues"))
	c.attrRevValues = len(xadesChildren(usp, "AttributeRevocationValues"))
	c.anyVData = len(xadesChildren(usp, "AnyValidationData"))
	c.completeCertRefsV1 = len(xadesChildren(usp, "CompleteCertificateRefs"))
	c.completeCertRefsV2 = len(xadesChildren(usp, "CompleteCertificateRefsV2"))
	c.completeRevRefs = len(xadesChildren(usp, "CompleteRevocationRefs"))
	c.attrCertRefsV1 = len(xadesChildren(usp, "AttributeCertificateRefs"))
	c.attrCertRefsV2 = len(xadesChildren(usp, "AttributeCertificateRefsV2"))
	c.attrRevRefs = len(xadesChildren(usp, "AttributeRevocationRefs"))
	c.sigAndRefsV1 = len(xadesChildren(usp, "SigAndRefsTimeStamp"))
	c.sigAndRefsV2 = len(xadesChildren(usp, "SigAndRefsTimeStampV2"))
	c.refsOnlyV1 = len(xadesChildren(usp, "RefsOnlyTimeStamp"))
	c.refsOnlyV2 = len(xadesChildren(usp, "RefsOnlyTimeStampV2"))
	// ArchiveTimeStamp shares its local name across the two XAdES namespaces, so it is counted by
	// namespace (the baseline form is v1.4.1; the v1.3.2 form is forbidden).
	if usp != nil {
		c.timeStampValidationData = len(childElems(usp, NamespaceXAdES141, "TimeStampValidationData"))
		c.archiveTS141 = len(childElems(usp, NamespaceXAdES141, "ArchiveTimeStamp"))
		c.archiveTS132 = len(childElems(usp, NamespaceXAdES, "ArchiveTimeStamp"))
	}
	return c, true
}

// cardBound is an inclusive cardinality bound [min, max]; max < 0 means unbounded.
type cardBound struct{ min, max int }

var (
	req1   = cardBound{1, 1}  // shall be present, exactly one
	req2up = cardBound{2, -1} // shall be present, two or more
	req1up = cardBound{1, -1} // shall be present, one or more
	forbid = cardBound{0, 0}  // shall not be present
	opt01  = cardBound{0, 1}  // may be present / conditioned, at most one
	optAny = cardBound{0, -1} // may be present / "*", any number
)

// baselineRule is the per-level cardinality requirement for one Table 2 element. level is indexed by
// BaselineLevel (B-B, B-T, B-LT, B-LTA).
type baselineRule struct {
	name  string
	count func(*baselineCounts) int
	level [4]cardBound
}

// baselineRules encodes the structurally-checkable EN 319 132-1 Table 2 presence and cardinality
// requirements. "Conditioned presence" / "may be present" / "*" map to optional bounds (their
// further conditions — e.g. B-LT validation-material completeness, requirements p/t/x — are semantic
// and verified by the SVA §5.6, not here). "shall be present" maps to a lower bound; "shall not be
// present" to an upper bound of zero.
var baselineRules = []baselineRule{
	{"QualifyingProperties", func(c *baselineCounts) int { return c.qualifyingProps }, [4]cardBound{req1, req1, req1, req1}},
	{"SignedProperties", func(c *baselineCounts) int { return c.signedProps }, [4]cardBound{req1, req1, req1, req1}},
	{"SignedSignatureProperties", func(c *baselineCounts) int { return c.signedSigProps }, [4]cardBound{req1, req1, req1, req1}},
	{"SignedDataObjectProperties", func(c *baselineCounts) int { return c.signedDataProps }, [4]cardBound{opt01, opt01, opt01, opt01}},
	{"UnsignedProperties", func(c *baselineCounts) int { return c.unsignedProps }, [4]cardBound{opt01, req1, req1, req1}},
	{"UnsignedSignatureProperties", func(c *baselineCounts) int { return c.unsignedSigProps }, [4]cardBound{opt01, req1, req1, req1}},
	{"ds:KeyInfo/X509Data", func(c *baselineCounts) int { return c.x509Data }, [4]cardBound{req1, req1, req1, req1}},
	{"ds:Reference", func(c *baselineCounts) int { return c.reference }, [4]cardBound{req2up, req2up, req2up, req2up}},
	{"SignedProperties ds:Reference", func(c *baselineCounts) int { return c.signedPropsRef }, [4]cardBound{req1, req1, req1, req1}},
	{"SigningTime", func(c *baselineCounts) int { return c.signingTime }, [4]cardBound{req1, req1, req1, req1}},
	{"SigningCertificateV2", func(c *baselineCounts) int { return c.signingCertV2 }, [4]cardBound{req1, req1, req1, req1}},
	{"SigningCertificate", func(c *baselineCounts) int { return c.signingCertV1 }, [4]cardBound{forbid, forbid, forbid, forbid}},
	{"SignerRole", func(c *baselineCounts) int { return c.signerRoleV1 }, [4]cardBound{forbid, forbid, forbid, forbid}},
	{"SignerRoleV2", func(c *baselineCounts) int { return c.signerRoleV2 }, [4]cardBound{opt01, opt01, opt01, opt01}},
	{"SignatureProductionPlace", func(c *baselineCounts) int { return c.sigProdPlaceV1 }, [4]cardBound{forbid, forbid, forbid, forbid}},
	{"SignatureProductionPlaceV2", func(c *baselineCounts) int { return c.sigProdPlaceV2 }, [4]cardBound{opt01, opt01, opt01, opt01}},
	{"SignaturePolicyIdentifier", func(c *baselineCounts) int { return c.sigPolicyID }, [4]cardBound{opt01, opt01, opt01, opt01}},
	{"SignatureTimeStamp", func(c *baselineCounts) int { return c.signatureTimeStamp }, [4]cardBound{optAny, req1up, req1up, req1up}},
	{"CertificateValues", func(c *baselineCounts) int { return c.certValues }, [4]cardBound{opt01, opt01, req1, req1}},
	{"RevocationValues", func(c *baselineCounts) int { return c.revValues }, [4]cardBound{opt01, opt01, req1, req1}},
	{"AttrAuthoritiesCertValues", func(c *baselineCounts) int { return c.attrAuthCertValues }, [4]cardBound{opt01, opt01, opt01, opt01}},
	{"AttributeRevocationValues", func(c *baselineCounts) int { return c.attrRevValues }, [4]cardBound{opt01, opt01, opt01, opt01}},
	{"CompleteCertificateRefs", func(c *baselineCounts) int { return c.completeCertRefsV1 }, [4]cardBound{forbid, forbid, forbid, forbid}},
	{"CompleteCertificateRefsV2", func(c *baselineCounts) int { return c.completeCertRefsV2 }, [4]cardBound{opt01, opt01, forbid, forbid}},
	{"CompleteRevocationRefs", func(c *baselineCounts) int { return c.completeRevRefs }, [4]cardBound{opt01, opt01, forbid, forbid}},
	{"AttributeCertificateRefs", func(c *baselineCounts) int { return c.attrCertRefsV1 }, [4]cardBound{forbid, forbid, forbid, forbid}},
	{"AttributeCertificateRefsV2", func(c *baselineCounts) int { return c.attrCertRefsV2 }, [4]cardBound{opt01, opt01, forbid, forbid}},
	{"AttributeRevocationRefs", func(c *baselineCounts) int { return c.attrRevRefs }, [4]cardBound{opt01, opt01, forbid, forbid}},
	{"SigAndRefsTimeStamp", func(c *baselineCounts) int { return c.sigAndRefsV1 }, [4]cardBound{forbid, forbid, forbid, forbid}},
	{"SigAndRefsTimeStampV2", func(c *baselineCounts) int { return c.sigAndRefsV2 }, [4]cardBound{optAny, optAny, forbid, forbid}},
	{"RefsOnlyTimeStamp", func(c *baselineCounts) int { return c.refsOnlyV1 }, [4]cardBound{forbid, forbid, forbid, forbid}},
	{"RefsOnlyTimeStampV2", func(c *baselineCounts) int { return c.refsOnlyV2 }, [4]cardBound{optAny, optAny, forbid, forbid}},
	{"xadesv141:TimeStampValidationData", func(c *baselineCounts) int { return c.timeStampValidationData }, [4]cardBound{optAny, optAny, optAny, req1up}},
	{"xadesv141:ArchiveTimeStamp", func(c *baselineCounts) int { return c.archiveTS141 }, [4]cardBound{optAny, optAny, optAny, req1up}},
	{"ArchiveTimeStamp (v1.3.2)", func(c *baselineCounts) int { return c.archiveTS132 }, [4]cardBound{forbid, forbid, forbid, forbid}},
}

// CheckBaseline verifies that sigEl's XAdES signature structurally conforms to the EN 319 132-1
// Table 2 presence and cardinality requirements of the given baseline level: every "shall be present"
// element is present (with valid cardinality), no "shall not be present" element is present, and
// bounded-cardinality elements are within bounds. B-LT/B-LTA require the embedded CertificateValues and
// RevocationValues containers the project baseline contract selects; B-LTA additionally requires
// TimeStampValidationData. It returns nil on conformance, or an error listing every violation. It does
// not verify the semantic completeness of B-LT/B-LTA validation material (requirements p/t/x) — that is
// established by the §5.6 LTA validation process — nor the deep content requirements that other
// validation steps already enforce (e.g. the
// SigningCertificateV2 binding).
func CheckBaseline(sigEl *Element, level BaselineLevel) error {
	return checkBaseline(etreeEl(sigEl), level)
}

func checkBaseline(sigEl *etree.Element, level BaselineLevel) error {
	if level < BaselineBB || level > BaselineBLTA {
		return fmt.Errorf("xmldsig: invalid baseline level %d", int(level))
	}
	c, ok := countBaselineElements(sigEl)
	if !ok {
		return fmt.Errorf("xmldsig: not a XAdES signature (no QualifyingProperties)")
	}
	var violations []string
	for _, r := range baselineRules {
		n, b := r.count(c), r.level[level]
		switch {
		case n < b.min:
			violations = append(violations, fmt.Sprintf("%s present %d, %s requires at least %d", r.name, n, level, b.min))
		case b.max >= 0 && n > b.max:
			if b.max == 0 {
				violations = append(violations, fmt.Sprintf("%s present %d, %s requires it absent", r.name, n, level))
			} else {
				violations = append(violations, fmt.Sprintf("%s present %d, %s allows at most %d", r.name, n, level, b.max))
			}
		}
	}
	if len(violations) > 0 {
		return fmt.Errorf("xmldsig: signature does not conform to %s: %s", level, strings.Join(violations, "; "))
	}
	return nil
}

// DetectBaseline returns the highest baseline level sigEl's signature conforms to, or ok=false when
// it is not a XAdES signature or meets no level. B-T, B-LT, and B-LTA are distinguished by their
// hard-required SignatureTimeStamp, validation-value containers, and v1.4.1 ArchiveTimeStamp.
func DetectBaseline(sigEl *Element) (BaselineLevel, bool) {
	return detectBaseline(etreeEl(sigEl))
}

func detectBaseline(sigEl *etree.Element) (BaselineLevel, bool) {
	if _, ok := countBaselineElements(sigEl); !ok {
		return 0, false
	}
	if checkBaseline(sigEl, BaselineBLTA) == nil {
		return BaselineBLTA, true
	}
	if checkBaseline(sigEl, BaselineBLT) == nil {
		return BaselineBLT, true
	}
	if checkBaseline(sigEl, BaselineBT) == nil {
		return BaselineBT, true
	}
	if checkBaseline(sigEl, BaselineBB) == nil {
		return BaselineBB, true
	}
	return 0, false
}
