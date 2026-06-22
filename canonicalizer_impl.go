package xmldsig

import (
	"fmt"

	"github.com/beevik/etree"

	"github.com/greatliontech/xmldsig/internal/c14n"
)

// c14nCanonicalizer adapts the internal c14n engine to the public Canonicalizer interface.
type c14nCanonicalizer struct {
	id   AlgorithmID
	opts c14n.Options
}

func (c c14nCanonicalizer) Canonicalize(nodes ...*etree.Element) ([]byte, error) {
	return c14n.Canonicalize(c.opts, nodes...)
}

func (c c14nCanonicalizer) Algorithm() AlgorithmID { return c.id }

// NewCanonicalizer returns a Canonicalizer for one of the six canonicalization-method
// URIs (docs/spec/canonicalization.md §1). For the exclusive variants, inclusivePrefixes
// is the InclusiveNamespaces PrefixList (use "#default" for the default namespace); it is
// ignored for the inclusive (1.0/1.1) variants.
func NewCanonicalizer(id AlgorithmID, inclusivePrefixes ...string) (Canonicalizer, error) {
	opts, ok := canonicalizationOptions(id, inclusivePrefixes)
	if !ok {
		return nil, fmt.Errorf("xmldsig: %q is not a canonicalization algorithm", id)
	}
	return c14nCanonicalizer{id: id, opts: opts}, nil
}

// canonicalizationOptions maps a canonicalization-method URI to engine options.
func canonicalizationOptions(id AlgorithmID, prefixes []string) (c14n.Options, bool) {
	switch id {
	case AlgC14N10:
		return c14n.Options{Version: c14n.V10}, true
	case AlgC14N10WithComments:
		return c14n.Options{Version: c14n.V10, WithComments: true}, true
	case AlgC14N11:
		return c14n.Options{Version: c14n.V11}, true
	case AlgC14N11WithComments:
		return c14n.Options{Version: c14n.V11, WithComments: true}, true
	case AlgExcC14N:
		return c14n.Options{Version: c14n.Exclusive, InclusivePrefixes: prefixes}, true
	case AlgExcC14NWithComments:
		return c14n.Options{Version: c14n.Exclusive, WithComments: true, InclusivePrefixes: prefixes}, true
	default:
		return c14n.Options{}, false
	}
}
