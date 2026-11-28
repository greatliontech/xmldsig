package c14n

import (
	"errors"
	"fmt"
	"strings"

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

// estimateElementSize walks el's non-excluded subtree iteratively using a stack-backed slice to
// compute a tight upper-bound byte capacity for s.buf, avoiding repeated slice-growth copies on
// medium and large XML documents.
func estimateElementSize(el *etree.Element, opts Options) int {
	if el == nil || opts.Excluded[el] {
		return 0
	}
	maxNSDeclLen := 0
	if opts.Version == Exclusive {
		for p := el; p != nil; p = p.Parent() {
			for _, a := range p.Attr {
				if a.Space == "xmlns" {
					if l := len(a.Key) + len(a.Value) + 10; l > maxNSDeclLen {
						maxNSDeclLen = l
					}
				}
			}
		}
	}
	var stackBuf [256]*etree.Element
	stack := append(stackBuf[:0], el)
	n := 64 // slack for apex inherited namespace/xml:* fix-ups and entity escapes
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		n += len(cur.Tag)*2 + 6
		if cur.Space != "" {
			n += len(cur.Space)*2 + 2
			if maxNSDeclLen > 0 && (cur.Parent() == nil || cur.Parent().Space != cur.Space) {
				n += maxNSDeclLen
			}
		}
		for _, a := range cur.Attr {
			n += len(a.Space) + len(a.Key) + len(a.Value) + 5
			if a.Space == "xmlns" && opts.Version == Exclusive {
				if l := len(a.Key) + len(a.Value) + 10; l > maxNSDeclLen {
					maxNSDeclLen = l
				}
			}
		}
		for _, tok := range cur.Child {
			switch t := tok.(type) {
			case *etree.Element:
				if !opts.Excluded[t] {
					stack = append(stack, t)
				}
			case *etree.CharData:
				n += len(t.Data)
			case *etree.Comment:
				if opts.WithComments {
					n += len(t.Data) + 7
				}
			case *etree.ProcInst:
				n += len(t.Target) + len(t.Inst) + 5
			}
		}
	}
	return n
}

// Canonicalize returns the canonical octets of the given element subtrees, in the order
// given. Each element is treated as an apex of the node-set: namespace context and (for
// V10) xml:* attributes in scope from its out-of-set ancestors are rendered onto it.
func Canonicalize(opts Options, nodes ...*etree.Element) ([]byte, error) {
	if err := validate(opts); err != nil {
		return nil, err
	}
	capHint := 0
	for _, n := range nodes {
		if n == nil {
			return nil, errors.New("c14n: nil element in node-set")
		}
		if !isExcludedOrDescendant(n, opts.Excluded) {
			capHint += estimateElementSize(n, opts)
		}
	}
	var s serializer
	s.init(opts, capHint)
	for _, n := range nodes {
		s.loadInheritedScope(n)
		if s.err != nil {
			return nil, s.err
		}
		if isExcludedOrDescendant(n, opts.Excluded) {
			if err := validateSubtreeNamespaceURIs(n); err != nil {
				return nil, err
			}
			continue
		}
		s.element(n, true)
		if s.err != nil {
			return nil, s.err
		}
	}
	return s.buf, nil
}

func isExcludedOrDescendant(el *etree.Element, excluded map[*etree.Element]bool) bool {
	if len(excluded) == 0 {
		return false
	}
	for p := el; p != nil; p = p.Parent() {
		if excluded[p] {
			return true
		}
	}
	return false
}

func isTopLevelWhitespace(s string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\n', '\r':
		default:
			return false
		}
	}
	return true
}

// CanonicalizeDocument returns the canonical octets of a whole document, including the
// processing instructions and (when WithComments) comments that sit outside the document
// element, with the leading/trailing newline rules of Canonical XML 1.0 §2.4.
func CanonicalizeDocument(opts Options, doc *etree.Document) ([]byte, error) {
	if err := validate(opts); err != nil {
		return nil, err
	}
	if doc == nil {
		return nil, errors.New("c14n: nil document")
	}
	var root *etree.Element
	rootCount := 0
	extraTopBytes := 0
	for i, tok := range doc.Child {
		switch t := tok.(type) {
		case *etree.Element:
			root = t
			rootCount++
		case *etree.CharData:
			s := t.Data
			if i == 0 && strings.HasPrefix(s, "\xEF\xBB\xBF") {
				s = s[len("\xEF\xBB\xBF"):]
			}
			if !isTopLevelWhitespace(s) {
				return nil, errors.New("c14n: non-whitespace character data outside root element")
			}
		case *etree.ProcInst:
			if t.Target != "xml" {
				extraTopBytes += len(t.Target) + len(t.Inst) + 6
			}
		case *etree.Comment:
			if opts.WithComments {
				extraTopBytes += len(t.Data) + 8
			}
		}
	}
	if rootCount == 0 {
		return nil, errors.New("c14n: document has no root element")
	}
	if rootCount > 1 {
		return nil, fmt.Errorf("c14n: document has %d root elements, want exactly 1", rootCount)
	}
	var s serializer
	s.init(opts, estimateElementSize(root, opts)+extraTopBytes)
	passedRoot := false
	for _, tok := range doc.Child {
		switch t := tok.(type) {
		case *etree.Element:
			passedRoot = true
			if opts.Excluded[t] {
				if err := validateSubtreeNamespaceURIs(t); err != nil {
					return nil, err
				}
				continue
			}
			s.resetNamespaceState()
			s.element(t, true)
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
