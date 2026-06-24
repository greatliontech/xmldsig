package xmldsig

import (
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/beevik/etree"
)

// buildRenewedDigestsV2 constructs a xadesv141:RenewedDigestsV2 unsigned property (EN 319 132-1
// §5.5.3): for every ds:Reference of every signed detached ds:Manifest, it records the detached
// object's digest recomputed under spec.DigestMethod (NewSDODigestValue) and the digest of the
// canonicalized manifest ds:Reference element (OriginalRefDigest), binding the recomputed value to
// the specific reference. So a substitution of a detached object is detected even if the manifest's
// own (now-weak) digest algorithm is broken. It errors if the signature carries no signed
// ds:Manifest referencing detached objects (the property "shall not be used" then, §5.5.3).
func buildRenewedDigestsV2(doc *etree.Document, sigEl *etree.Element, spec *RenewedDigestsSpec) (*etree.Element, error) {
	if spec.DigestMethod == "" {
		return nil, errors.New("xmldsig: RenewedDigestsV2 requires a DigestMethod")
	}
	c14n := spec.Canonicalization
	if c14n == "" {
		c14n = AlgExcC14N
	}

	rd := etree.NewElement("xadesv141:RenewedDigestsV2")
	rd.CreateAttr("xmlns:xadesv141", NamespaceXAdES141)
	rd.CreateElement("ds:CanonicalizationMethod").CreateAttr(attrAlgorithm, string(c14n))
	rd.CreateElement("ds:DigestMethod").CreateAttr(attrAlgorithm, string(spec.DigestMethod))

	manifests, err := signedManifestElements(doc, sigEl)
	if err != nil {
		return nil, err
	}
	count := 0
	for _, mani := range manifests {
		for _, refEl := range childElems(mani, NamespaceDS, elemReference) {
			ref, err := parseReference(refEl)
			if err != nil {
				return nil, err
			}
			// NewSDODigestValue: the detached object's processed octets, digested under DigestMethod.
			data, err := referenceDigestInput(ref, doc, defaultIDAttrs)
			if err != nil {
				return nil, fmt.Errorf("xmldsig: RenewedDigestsV2 reference %q: %w", ref.URI, err)
			}
			newSDO, err := digest(spec.DigestMethod, data)
			if err != nil {
				return nil, err
			}
			// OriginalRefDigest: the canonicalized manifest ds:Reference element, digested under DigestMethod.
			c14nRef, err := canonicalizeNodeSet(&nodeSet{doc: doc, apex: refEl}, c14n, nil)
			if err != nil {
				return nil, err
			}
			origRef, err := digest(spec.DigestMethod, c14nRef)
			if err != nil {
				return nil, err
			}
			rdv := rd.CreateElement("xadesv141:RecomputedDigestValue")
			rdv.CreateElement("xadesv141:NewSDODigestValue").SetText(base64.StdEncoding.EncodeToString(newSDO))
			rdv.CreateElement("xadesv141:OriginalRefDigest").SetText(base64.StdEncoding.EncodeToString(origRef))
			count++
		}
	}
	if count == 0 {
		return nil, errors.New("xmldsig: RenewedDigestsV2: the signature has no signed ds:Manifest references (§5.5.3 forbids the property then)")
	}
	return rd, nil
}

// signedManifestElements returns the ds:Manifest elements that are signed — i.e. the target of a
// SignedInfo ds:Reference of Type ManifestReferenceType. Each is dereferenced exactly as the verifier
// dereferences the reference: resolveID rejects an Id matching multiple elements (a wrapping risk), so
// the renewed digests are computed over the very manifest the signature covers, not a same-Id injected
// one (INV-REF-IS-WHAT-APP-READS).
func signedManifestElements(doc *etree.Document, sigEl *etree.Element) ([]*etree.Element, error) {
	sig, err := ParseSignature(sigEl)
	if err != nil {
		return nil, err
	}
	var out []*etree.Element
	for _, ref := range sig.SignedInfo.References {
		if ref.Type != ManifestReferenceType {
			continue
		}
		id, err := objectReferenceTarget(ref.URI)
		if err != nil {
			return nil, err
		}
		el, err := resolveID(doc.Root(), id, defaultIDAttrs)
		if err != nil {
			return nil, err
		}
		if el != nil && nsLocal(el, NamespaceDS, elemManifest) {
			out = append(out, el)
		}
	}
	return out, nil
}
