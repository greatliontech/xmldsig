package xmldsig

import "github.com/beevik/etree"

// Canonicalizer turns an XML node-set into the deterministic octet stream defined by a
// canonicalization algorithm (docs/spec/canonicalization.md). For a fixed input node-set
// and algorithm the output is byte-for-byte deterministic (INV-C14N-DETERMINISM).
//
// The elements passed to Canonicalize are the apex elements of the node-set, in document
// order; each is canonicalized together with its in-scope context per the algorithm. The
// concrete implementations land in chunks 2–4.
type Canonicalizer interface {
	// Canonicalize returns the canonical octets of the given node-set.
	Canonicalize(nodes ...*etree.Element) ([]byte, error)
	// Algorithm reports the canonicalization algorithm this canonicalizer implements.
	Algorithm() AlgorithmID
}
