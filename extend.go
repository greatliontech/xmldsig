package xmldsig

import (
	"context"
	"crypto"
	"errors"
	"fmt"

	"github.com/beevik/etree"
)

// The XAdES levels are raised post-signing by the per-level Extend* functions, because they
// annotate or timestamp the already-computed SignatureValue (EN 319 132-1 §6). Each function takes
// its required input as a parameter and a level-specific *Options struct for the rest, so a field
// that does not apply to a level is unrepresentable:
//
//   ExtendT   — B-T: a SignatureTimeStamp over the canonicalized ds:SignatureValue.
//   ExtendC   — XAdES-C: CompleteCertificateRefs + CompleteRevocationRefs (references to the CA
//               chain and revocation data).
//   ExtendX   — XAdES-X: a SigAndRefsTimeStamp / RefsOnlyTimeStamp over the references (and, for
//               SigAndRefs, the signature value and signature timestamps).
//   ExtendLT  — B-LT: the validation-data VALUES (CertificateValues, RevocationValues) embedded so
//               the signature is self-contained; independent of ExtendC/ExtendX.
//   ExtendLTA — B-LTA: an archive timestamp (xadesv141:ArchiveTimeStamp) over the whole signature;
//               repeatable for timestamp renewal (each archive timestamp covers the properties and
//               earlier archive timestamps preceding it).

// ExtendTOptions carries the optional knobs for ExtendT; the required TSA client is a parameter.
type ExtendTOptions struct {
	Canonicalization AlgorithmID     // c14n for the timestamp imprint; default exclusive c14n
	ImprintDigest    AlgorithmID     // digest the TSA imprints; default SHA-256
	Context          context.Context // default context.Background()
}

// ExtendCOptions carries the optional knobs for ExtendC; the required CompleteRefs is a parameter.
type ExtendCOptions struct {
	// UseV2 emits the EN 319 132-1 V2 form CompleteCertificateRefsV2 (xadesv141, with IssuerSerialV2
	// certificate references). Default (false) emits the legacy TS 101 903 V1 CompleteCertificateRefs.
	UseV2 bool
}

// ExtendXOptions carries the optional knobs for ExtendX; the required TSA client is a parameter.
type ExtendXOptions struct {
	XTimeStamp       XTimeStamp      // variant: XSigAndRefs (default) or XRefsOnly
	Canonicalization AlgorithmID     // c14n for the timestamp imprint; default exclusive c14n
	ImprintDigest    AlgorithmID     // digest the TSA imprints; default SHA-256
	Context          context.Context // default context.Background()
	// UseV2 emits the EN 319 132-1 V2 forms SigAndRefsTimeStampV2 / RefsOnlyTimeStampV2 (§A.1.5,
	// covering the V2 reference properties). Default (false) emits the legacy TS 101 903 V1 forms.
	UseV2 bool
}

// ExtendLTAOptions carries the optional knobs for ExtendLTA; the required TSA client is a parameter.
type ExtendLTAOptions struct {
	// TimeStampValidationData is the timestamps' validation data embedded with the archive timestamp
	// (the TSU certificate/revocation material). BaselineBLTA conformance requires it to be present, so
	// a baseline-conformant first LTA extension supplies it; renewal calls can omit it when the
	// signature already carries that material.
	TimeStampValidationData *ValidationData
	// RenewManifestDigests, when set, incorporates a xadesv141:RenewedDigestsV2 unsigned property
	// (EN 319 132-1 §5.5.3) BEFORE the archive timestamp: for every reference of every signed detached
	// ds:Manifest, it records the detached object's digest recomputed under a stronger algorithm, so a
	// substitution is detected even if the manifest's own digest algorithm is broken.
	RenewManifestDigests *RenewedDigestsSpec
	Canonicalization     AlgorithmID     // c14n for the timestamp imprint; default exclusive c14n
	ImprintDigest        AlgorithmID     // digest the TSA imprints; default SHA-256
	Context              context.Context // default context.Background()
}

// extendConfig is the internal union the per-level Extend* functions populate and the internal
// extend* builders consume; it is never exposed.
type extendConfig struct {
	TSA                     TSAClient
	Canonicalization        AlgorithmID
	ImprintDigest           AlgorithmID
	Context                 context.Context
	CompleteRefs            *CompleteRefs
	XTimeStamp              XTimeStamp
	UseV2                   bool
	ValidationData          *ValidationData
	TimeStampValidationData *ValidationData
	RenewManifestDigests    *RenewedDigestsSpec
}

// RenewedDigestsSpec configures RenewedDigestsV2 generation (EN 319 132-1 §5.5.3).
type RenewedDigestsSpec struct {
	DigestMethod     AlgorithmID // the stronger digest algorithm for the recomputed values (required)
	Canonicalization AlgorithmID // canonicalization for the OriginalRefDigest; default exclusive c14n
}

func (o extendConfig) c14n() AlgorithmID {
	if o.Canonicalization == "" {
		return AlgExcC14N
	}
	return o.Canonicalization
}

func (o extendConfig) imprintHash() (crypto.Hash, error) {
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

func (o extendConfig) ctx() context.Context {
	if o.Context == nil {
		return context.Background()
	}
	return o.Context
}

// extendQP returns the XAdES QualifyingProperties the Extend* functions annotate, or an error when
// sigEl is not a XAdES signature.
func extendQP(sigEl *etree.Element) (*etree.Element, error) {
	qp := findQualifyingProperties(sigEl)
	if qp == nil {
		return nil, errors.New("xmldsig: not a XAdES signature (no QualifyingProperties to extend)")
	}
	return qp, nil
}

// ExtendT raises the XAdES signature sigEl in doc to B-T: a SignatureTimeStamp over the canonicalized
// ds:SignatureValue, stamped by tsa. The signature must already be XAdES; the document is mutated in
// place.
func ExtendT(doc *Document, sigEl *Element, tsa TSAClient, opts ExtendTOptions) error {
	esig := etreeEl(sigEl)
	qp, err := extendQP(esig)
	if err != nil {
		return err
	}
	return extendT(etreeDoc(doc), esig, qp, extendConfig{
		TSA: tsa, Canonicalization: opts.Canonicalization, ImprintDigest: opts.ImprintDigest, Context: opts.Context,
	})
}

// ExtendC raises the XAdES signature sigEl to XAdES-C: CompleteCertificateRefs and
// CompleteRevocationRefs built from refs. The document is mutated in place.
func ExtendC(doc *Document, sigEl *Element, refs *CompleteRefs, opts ExtendCOptions) error {
	qp, err := extendQP(etreeEl(sigEl))
	if err != nil {
		return err
	}
	return extendC(qp, extendConfig{CompleteRefs: refs, UseV2: opts.UseV2})
}

// ExtendX raises the XAdES signature sigEl in doc to XAdES-X: a SigAndRefsTimeStamp (default) or
// RefsOnlyTimeStamp, stamped by tsa. ExtendC must have run first (it timestamps the references). The
// document is mutated in place.
func ExtendX(doc *Document, sigEl *Element, tsa TSAClient, opts ExtendXOptions) error {
	esig := etreeEl(sigEl)
	qp, err := extendQP(esig)
	if err != nil {
		return err
	}
	return extendX(etreeDoc(doc), esig, qp, extendConfig{
		TSA: tsa, XTimeStamp: opts.XTimeStamp, UseV2: opts.UseV2,
		Canonicalization: opts.Canonicalization, ImprintDigest: opts.ImprintDigest, Context: opts.Context,
	})
}

// ExtendLT raises the XAdES signature sigEl to B-LT: the validation-data VALUES (CertificateValues,
// RevocationValues) in data embedded so the signature is self-contained. The document is mutated in
// place.
func ExtendLT(doc *Document, sigEl *Element, data *ValidationData) error {
	_ = doc // the B-LT values are embedded in the signature; no document-level work
	qp, err := extendQP(etreeEl(sigEl))
	if err != nil {
		return err
	}
	return extendLT(qp, extendConfig{ValidationData: data})
}

// ExtendLTA raises the XAdES signature sigEl in doc to B-LTA: an archive timestamp over the whole
// signature, stamped by tsa. Repeatable for timestamp renewal. The document is mutated in place.
func ExtendLTA(doc *Document, sigEl *Element, tsa TSAClient, opts ExtendLTAOptions) error {
	esig := etreeEl(sigEl)
	qp, err := extendQP(esig)
	if err != nil {
		return err
	}
	return extendLTA(etreeDoc(doc), esig, qp, extendConfig{
		TSA: tsa, TimeStampValidationData: opts.TimeStampValidationData, RenewManifestDigests: opts.RenewManifestDigests,
		Canonicalization: opts.Canonicalization, ImprintDigest: opts.ImprintDigest, Context: opts.Context,
	})
}

// extendT adds a SignatureTimeStamp: a timestamp over the canonicalized ds:SignatureValue.
func extendT(doc *etree.Document, sigEl, qp *etree.Element, opts extendConfig) error {
	if opts.TSA == nil {
		return errors.New("xmldsig: ExtendT requires a non-nil TSA client")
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
	sig, err := parseSignature(sigEl)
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
