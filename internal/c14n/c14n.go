package c14n

import (
	"errors"
	"fmt"

	"github.com/beevik/etree"
)

// ErrUnsupported reports a canonicalization variant not yet implemented by the engine.
var ErrUnsupported = errors.New("c14n: unsupported canonicalization variant")

// validate rejects option combinations the engine cannot yet honor, so a caller never
// receives silently-wrong canonical output.
func validate(opts Options) error {
	switch opts.Version {
	case V10, V11, Exclusive:
		return nil
	default:
		return fmt.Errorf("%w: version %d", ErrUnsupported, opts.Version)
	}
}

// Canonicalize returns the canonical octets of the given element subtrees, in the order
// given. Each element is treated as an apex of the node-set: namespace context and (for
// V10) xml:* attributes in scope from its out-of-set ancestors are rendered onto it.
func Canonicalize(opts Options, nodes ...*etree.Element) ([]byte, error) {
	if err := validate(opts); err != nil {
		return nil, err
	}
	s := &serializer{opts: opts}
	for _, n := range nodes {
		if n == nil {
			return nil, errors.New("c14n: nil element in node-set")
		}
		if opts.Excluded[n] {
			continue
		}
		s.element(n, inheritedScope(n), nsMap{}, true)
		if s.err != nil {
			return nil, s.err
		}
	}
	return s.buf, nil
}

// CanonicalizeDocument returns the canonical octets of a whole document, including the
// processing instructions and (when WithComments) comments that sit outside the document
// element, with the leading/trailing newline rules of Canonical XML 1.0 §2.4.
func CanonicalizeDocument(opts Options, doc *etree.Document) ([]byte, error) {
	if err := validate(opts); err != nil {
		return nil, err
	}
	if doc.Root() == nil {
		return nil, errors.New("c14n: document has no root element")
	}
	s := &serializer{opts: opts}
	passedRoot := false
	for _, tok := range doc.Child {
		switch t := tok.(type) {
		case *etree.Element:
			passedRoot = true
			if opts.Excluded[t] {
				continue
			}
			s.element(t, nsMap{}, nsMap{}, true)
			if s.err != nil {
				return nil, s.err
			}
		case *etree.ProcInst:
			if t.Target == "xml" {
				continue // the XML declaration is omitted from canonical output
			}
			if passedRoot {
				s.writeByte('\n')
				s.writeProcInst(t)
			} else {
				s.writeProcInst(t)
				s.writeByte('\n')
			}
		case *etree.Comment:
			if !s.opts.WithComments {
				continue
			}
			if passedRoot {
				s.writeByte('\n')
				s.writeString("<!--")
				s.writeString(t.Data)
				s.writeString("-->")
			} else {
				s.writeString("<!--")
				s.writeString(t.Data)
				s.writeString("-->")
				s.writeByte('\n')
			}
		}
		// Top-level CharData (whitespace outside the document element) and Directives
		// (DOCTYPE) are discarded per the canonicalization rules.
	}
	return s.buf, nil
}
