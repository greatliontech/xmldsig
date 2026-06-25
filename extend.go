package xmldsig

import (
	"context"
	"crypto"
	"errors"
	"fmt"

	"github.com/beevik/etree"
)

// Level identifies a XAdES level that Extend can raise an existing signature to by adding
// unsigned qualifying properties (EN 319 132-1 §6). Levels are added post-signing because
// they annotate or timestamp the already-computed SignatureValue.
type Level int

const (
	// LevelT adds a SignatureTimeStamp over the canonicalized ds:SignatureValue.
	LevelT Level = iota + 1
	// LevelC adds CompleteCertificateRefs and CompleteRevocationRefs (references to the CA chain
	// and revocation data). Requires ExtendOptions.CompleteRefs.
	LevelC
	// LevelX adds a SigAndRefsTimeStamp or RefsOnlyTimeStamp over the references (and, for
	// SigAndRefs, the signature value and signature timestamps). Requires a TSA client.
	LevelX
	// LevelLT adds the B-LT validation-data values (CertificateValues, RevocationValues): the
	// actual cert/CRL/OCSP material embedded so the signature is self-contained. Requires
	// ExtendOptions.ValidationData. Independent of LevelC/LevelX (B-LT skips the refs model).
	LevelLT
	// LevelLTA adds the B-LTA archive timestamp (xadesv141:ArchiveTimeStamp) over the whole
	// signature, plus TimeStampValidationData carrying the timestamps' validation data when
	// ExtendOptions.TimeStampValidationData is supplied. BaselineBLTA conformance requires that
	// TimeStampValidationData be present, so a baseline-conformant first LTA extension supplies it;
	// renewal calls can leave it nil to avoid duplicating validation material. Requires a TSA client.
	// Repeatable for timestamp renewal: each archive timestamp covers all properties (and earlier
	// archive timestamps) preceding it.
	LevelLTA
)

// ExtendOptions configures Extend.
type ExtendOptions struct {
	TSA              TSAClient       // required for timestamp levels (LevelT, LevelX)
	Canonicalization AlgorithmID     // c14n for timestamp imprints; default exclusive c14n
	ImprintDigest    AlgorithmID     // digest the TSA imprints; default SHA-256
	Context          context.Context // default context.Background()
	CompleteRefs     *CompleteRefs   // required for LevelC (certificate/revocation references)
	XTimeStamp       XTimeStamp      // LevelX variant: XSigAndRefs (default) or XRefsOnly
	// UseV2 selects the EN 319 132-1 V2 forms for the legacy XAdES-C/X building blocks: LevelC emits
	// CompleteCertificateRefsV2 (xadesv141, with IssuerSerialV2 certificate references) and LevelX
	// emits SigAndRefsTimeStampV2 / RefsOnlyTimeStampV2 (§A.1.5, covering the V2 reference properties).
	// Default (false) emits the legacy TS 101 903 V1 forms.
	UseV2          bool
	ValidationData *ValidationData // required for LevelLT (embedded cert/CRL/OCSP values)

	// TimeStampValidationData is the timestamps' validation data embedded by LevelLTA (the TSU
	// certificate/revocation material). BaselineBLTA conformance requires it to be present, though
	// renewal calls can omit it when the signature already carries that material.
	TimeStampValidationData *ValidationData

	// RenewManifestDigests, when set on LevelLTA, incorporates a xadesv141:RenewedDigestsV2 unsigned
	// property (EN 319 132-1 §5.5.3) BEFORE the archive timestamp: for every reference of every signed
	// detached ds:Manifest, it records the detached object's digest recomputed under a stronger
	// algorithm, so a substitution is detected even if the manifest's own digest algorithm is broken.
	RenewManifestDigests *RenewedDigestsSpec
}

// RenewedDigestsSpec configures RenewedDigestsV2 generation (EN 319 132-1 §5.5.3).
type RenewedDigestsSpec struct {
	DigestMethod     AlgorithmID // the stronger digest algorithm for the recomputed values (required)
	Canonicalization AlgorithmID // canonicalization for the OriginalRefDigest; default exclusive c14n
}

func (o ExtendOptions) c14n() AlgorithmID {
	if o.Canonicalization == "" {
		return AlgExcC14N
	}
	return o.Canonicalization
}

func (o ExtendOptions) imprintHash() (crypto.Hash, error) {
	id := o.ImprintDigest
	if id == "" {
		id = AlgSHA256
	}
	h, ok := digestHash(id)
	if !ok {
		return 0, fmt.Errorf("xmldsig: unsupported imprint digest %q", id)
	}
	return h, nil
}

func (o ExtendOptions) ctx() context.Context {
	if o.Context == nil {
		return context.Background()
	}
	return o.Context
}

// Extend raises the XAdES signature sigEl in doc to the given level by adding the corresponding
// unsigned signature properties. The signature must already be XAdES (have QualifyingProperties).
// The document is mutated in place.
func Extend(doc *etree.Document, sigEl *etree.Element, level Level, opts ExtendOptions) error {
	qp := findQualifyingProperties(sigEl)
	if qp == nil {
		return errors.New("xmldsig: Extend requires a XAdES signature (no QualifyingProperties)")
	}
	switch level {
	case LevelT:
		return extendT(doc, sigEl, qp, opts)
	case LevelC:
		return extendC(qp, opts)
	case LevelX:
		return extendX(doc, sigEl, qp, opts)
	case LevelLT:
		return extendLT(qp, opts)
	case LevelLTA:
		return extendLTA(doc, sigEl, qp, opts)
	default:
		return fmt.Errorf("xmldsig: unsupported Extend level %d", level)
	}
}

// extendT adds a SignatureTimeStamp: a timestamp over the canonicalized ds:SignatureValue.
func extendT(doc *etree.Document, sigEl, qp *etree.Element, opts ExtendOptions) error {
	if opts.TSA == nil {
		return errors.New("xmldsig: LevelT requires a TSA client (ExtendOptions.TSA)")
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
	input, err := signatureTimeStampInput(doc, sig, c14n, nil)
	if err != nil {
		return err
	}
	token, err := opts.TSA.Timestamp(opts.ctx(), input, hash)
	if err != nil {
		return err
	}
	usp := ensureUnsignedSignatureProperties(qp)
	usp.AddChild(buildXAdESTimeStamp("SignatureTimeStamp", nil, c14n, token))
	return nil
}

// addDataObjectTimeStamps builds the signed data-object timestamps (XAdES.DataObjectTimeStamps)
// into SignedDataObjectProperties at signing time, after the references are in the tree but
// before digesting. It is a no-op when none are configured.
func addDataObjectTimeStamps(doc *etree.Document, sigEl *etree.Element, cfg config) error {
	if cfg.xades == nil || len(cfg.xades.DataObjectTimeStamps) == 0 {
		return nil
	}
	if cfg.tsa == nil {
		return errors.New("xmldsig: DataObjectTimeStamps require a TSA client (Signer.TSA)")
	}
	sig, err := ParseSignature(sigEl)
	if err != nil {
		return err
	}
	qp := findQualifyingProperties(sigEl)
	if qp == nil {
		return errors.New("xmldsig: data-object timestamps require XAdES SignedProperties")
	}
	sdop := xadesChild(xadesChild(qp, "SignedProperties"), "SignedDataObjectProperties")
	if sdop == nil {
		return errors.New("xmldsig: SignedDataObjectProperties missing for data-object timestamps")
	}

	for _, dts := range cfg.xades.DataObjectTimeStamps {
		name := "AllDataObjectsTimeStamp"
		var includes []string
		var includeIDs map[string]bool
		if len(dts.ObjectReferences) > 0 {
			name = "IndividualDataObjectsTimeStamp"
			includeIDs = map[string]bool{}
			for _, or := range dts.ObjectReferences {
				id, err := objectReferenceTarget(or)
				if err != nil {
					return err
				}
				includeIDs[id] = true
				includes = append(includes, or)
			}
		}
		input, err := dataObjectsTimeStampInput(doc, sig, defaultIDAttrs, includeIDs)
		if err != nil {
			return err
		}
		c14n := dts.Canonicalization
		if c14n == "" {
			c14n = AlgExcC14N
		}
		hashID := dts.ImprintDigest
		if hashID == "" {
			hashID = AlgSHA256
		}
		hash, ok := digestHash(hashID)
		if !ok {
			return fmt.Errorf("xmldsig: unsupported imprint digest %q", hashID)
		}
		token, err := cfg.tsa.Timestamp(context.Background(), input, hash)
		if err != nil {
			return err
		}
		sdop.AddChild(buildXAdESTimeStamp(name, includes, c14n, token))
	}
	return nil
}

// ensureUnsignedSignatureProperties returns the QualifyingProperties'
// UnsignedProperties/UnsignedSignatureProperties, creating them if absent.
func ensureUnsignedSignatureProperties(qp *etree.Element) *etree.Element {
	up := xadesChild(qp, "UnsignedProperties")
	if up == nil {
		up = qp.CreateElement("xades:UnsignedProperties")
	}
	usp := xadesChild(up, "UnsignedSignatureProperties")
	if usp == nil {
		usp = up.CreateElement("xades:UnsignedSignatureProperties")
	}
	return usp
}
