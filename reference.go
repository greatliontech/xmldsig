package xmldsig

import (
	"fmt"
	"strings"

	"github.com/beevik/etree"

	"github.com/greatliontech/xmldsig/internal/c14n"
)

// dereferenceURI resolves a Reference's URI to the initial data object of its transform chain
// (xmldsig-core1 §4.4.3.2) alongside the resolved same-document #id target element (if any).
// Same-document references yield a node-set with comments excluded; external dereference is
// disabled by default (docs/specs/security.md §5). idAttrs is the recognized ID-attribute set for
// "#id" resolution — it MUST be the same set the caller uses elsewhere, so the digest is taken
// over the same element the duplicate-ID wrapping check (resolveID) evaluates
// (INV-REF-IS-WHAT-APP-READS).
func dereferenceURI(ref *Reference, doc *etree.Document, idAttrs []IDAttr) (*dataObject, *etree.Element, error) {
	if !ref.HasURI {
		return nil, nil, fmt.Errorf("xmldsig: reference without a URI requires an application resolver (unsupported)")
	}
	uri := ref.URI
	switch {
	case uri == "":
		// The null URI: the whole document, comments excluded.
		return nodeData(&nodeSet{doc: doc, withComments: false}), nil, nil
	case strings.HasPrefix(uri, "#xpointer"):
		return nil, nil, fmt.Errorf("%w: XPointer reference %q", ErrUnsupportedTransform, uri)
	case strings.HasPrefix(uri, "#"):
		// Bare-name same-document reference: the identified element's subtree, comments excluded.
		el, err := resolveID(doc.Root(), uri[1:], idAttrs)
		if err != nil {
			return nil, nil, err
		}
		if el == nil {
			return nil, nil, fmt.Errorf("xmldsig: reference target %q not found", uri)
		}
		return nodeData(&nodeSet{doc: doc, apex: el, withComments: false}), el, nil
	default:
		return nil, nil, fmt.Errorf("xmldsig: external reference %q is not dereferenced (disabled for security)", uri)
	}
}

// referenceDigestInput computes the freshly allocated octet stream a Reference's DigestValue is
// taken over: dereference the URI, run the transform chain in order, and — if the result is still
// a node-set — apply the implicit Canonical XML conversion (INV-DIGEST-OVER-TRANSFORMED).
func referenceDigestInput(ref *Reference, doc *etree.Document, idAttrs []IDAttr) ([]byte, error) {
	octets, _, err := referenceDigestInputWithTarget(ref, doc, idAttrs)
	return octets, err
}

// referenceDigestInputWithTarget computes the freshly allocated post-transform octet stream for
// ref alongside its resolved same-document #id target element (nil for URI="" or external URIs),
// avoiding a duplicate resolveID DOM traversal during reference validation. Every success path
// returns a newly allocated []byte (from c14n serialization or base64 decoding) owned solely by
// the caller.
func referenceDigestInputWithTarget(ref *Reference, doc *etree.Document, idAttrs []IDAttr) ([]byte, *etree.Element, error) {
	// Dereference failure (URI not resolvable) is "data not found"; a failure later in the chain is a
	// processing failure over data that WAS obtained — the two map to different §5.2 sub-indications.
	obj, resolvedEl, err := dereferenceURI(ref, doc, idAttrs)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrSignedDataNotFound, err)
	}
	for _, t := range ref.Transforms {
		obj, err = applyTransform(obj, t)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: transform %q: %w", ErrReferenceProcessing, t.Algorithm, err)
		}
	}
	if obj.isOctets {
		if obj.octets == nil {
			return []byte{}, resolvedEl, nil
		}
		return obj.octets, resolvedEl, nil
	}
	// A node-set that reaches the digest with no explicit canonicalization is converted to
	// octets using Canonical XML 1.0 (xmldsig-core1 §4.4.3.2).
	octets, err := canonicalizeNodeSet(obj.nodes, AlgC14N10, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrReferenceProcessing, err)
	}
	if octets == nil {
		octets = []byte{}
	}
	return octets, resolvedEl, nil
}

// canonicalizeNodeSet canonicalizes a node-set with the given method, honoring its excluded
// subtrees and comment membership (a comment is emitted only if it is in the node-set AND the
// method includes comments).
func canonicalizeNodeSet(ns *nodeSet, method AlgorithmID, prefixes []string) ([]byte, error) {
	opts, ok := canonicalizationOptions(method, prefixes)
	if !ok {
		return nil, fmt.Errorf("xmldsig: %q is not a canonicalization method", method)
	}
	opts.Excluded = ns.excluded
	opts.WithComments = opts.WithComments && ns.withComments
	if ns.apex != nil {
		return c14n.Canonicalize(opts, ns.apex)
	}
	return c14n.CanonicalizeDocument(opts, ns.doc)
}
