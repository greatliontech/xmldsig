package xmldsig

import (
	"errors"
	"io"

	"github.com/beevik/etree"
	"github.com/greatliontech/xmldsig/internal/c14n"
)

// Document is an opaque handle to a parsed XML document. Obtain one from Parse (or FromEtree), pass
// it to the Sign* / Verify* / Validate / Extend* entry points, and serialize it with Bytes or
// WriteTo. It wraps the library's internal beevik/etree tree; reach that tree, when you must, via
// Etree.
type Document struct {
	doc *etree.Document
}

// Element is an opaque handle to an element within a Document — in particular the exact node a
// verified reference digested (ValidatedReference.Element), which the application must act on rather
// than re-resolving it by name (INV-REF-IS-WHAT-APP-READS, docs/specs/security.md §1). Inspect or
// extract verified subtrees via Tag, NamespaceURI, Text, Children, and CanonicalBytes, or reach the
// underlying tree node via Etree.
type Element struct {
	el *etree.Element
}

// FromEtree wraps a *etree.Document built or parsed with beevik/etree directly. The xmldsig Parse
// function already returns a wrapped Document; this is the interop escape hatch for callers that
// build the tree themselves. Returns nil for a nil document.
func FromEtree(doc *etree.Document) *Document { return wrapDoc(doc) }

// FromEtreeElement wraps a *etree.Element built with beevik/etree directly (e.g. a ds:Object payload
// for Request.Objects or SignEnveloping). Returns nil for a nil element.
func FromEtreeElement(el *etree.Element) *Element { return wrapEl(el) }

// Etree returns the underlying *etree.Document — the interop escape hatch for code that inspects or
// mutates the tree with beevik/etree directly. Returns nil for a nil Document.
func (d *Document) Etree() *etree.Document { return etreeDoc(d) }

// Etree returns the underlying *etree.Element — the interop escape hatch. Returns nil for a nil
// Element.
func (e *Element) Etree() *etree.Element { return etreeEl(e) }

// Root returns the document's root element, or nil if there is none.
func (d *Document) Root() *Element {
	if d == nil || d.doc == nil {
		return nil
	}
	return wrapEl(d.doc.Root())
}

// Bytes serializes the document to XML.
func (d *Document) Bytes() ([]byte, error) {
	if d == nil || d.doc == nil {
		return nil, errors.New("xmldsig: nil Document")
	}
	return d.doc.WriteToBytes()
}

// WriteTo serializes the document to w.
func (d *Document) WriteTo(w io.Writer) (int64, error) {
	if d == nil || d.doc == nil {
		return 0, errors.New("xmldsig: nil Document")
	}
	return d.doc.WriteTo(w)
}

// Tag returns the element's local (unprefixed) name, or "" for a nil Element.
func (e *Element) Tag() string {
	if e == nil || e.el == nil {
		return ""
	}
	return e.el.Tag
}

// NamespaceURI returns the XML namespace URI associated with the element, or "" if the element is
// in no namespace (or e is nil).
func (e *Element) NamespaceURI() string {
	if e == nil || e.el == nil {
		return ""
	}
	return e.el.NamespaceURI()
}

// Text returns the element's character-data content, or "" for a nil Element.
func (e *Element) Text() string {
	if e == nil || e.el == nil {
		return ""
	}
	return e.el.Text()
}

// Children returns the element's direct child elements in document order, or nil if there are none
// (or e is nil).
func (e *Element) Children() []*Element {
	if e == nil || e.el == nil {
		return nil
	}
	var out []*Element
	for _, tok := range e.el.Child {
		if c, ok := tok.(*etree.Element); ok {
			out = append(out, wrapEl(c))
		}
	}
	return out
}

// CanonicalBytes serializes the element subtree using Canonical XML 1.0 (without comments),
// materializing any in-scope namespace declarations inherited from ancestor elements onto the root
// of the returned XML fragment. Note that CanonicalBytes operates on this Element's current XML
// tree; when extracting signed application payloads from a ValidatedReference, prefer
// ValidatedReference.PayloadBytes(), which operates exclusively on the post-transform DigestInput
// octets (INV-REF-IS-WHAT-APP-READS).
func (e *Element) CanonicalBytes() ([]byte, error) {
	if e == nil || e.el == nil {
		return nil, errors.New("xmldsig: nil Element")
	}
	return c14n.Canonicalize(c14n.Options{Version: c14n.V10}, e.el)
}

// wrapDoc / wrapEl wrap etree nodes, mapping nil to nil so a wrapped handle is never a non-nil
// pointer around a nil node.
func wrapDoc(d *etree.Document) *Document {
	if d == nil {
		return nil
	}
	return &Document{doc: d}
}

func wrapEl(e *etree.Element) *Element {
	if e == nil {
		return nil
	}
	return &Element{el: e}
}

// wrapEls wraps a slice of etree elements (nil-preserving).
func wrapEls(els []*etree.Element) []*Element {
	if els == nil {
		return nil
	}
	out := make([]*Element, len(els))
	for i, e := range els {
		out[i] = wrapEl(e)
	}
	return out
}

// etreeDoc / etreeEl unwrap to the internal etree node, mapping nil to nil.
func etreeDoc(d *Document) *etree.Document {
	if d == nil {
		return nil
	}
	return d.doc
}

func etreeEl(e *Element) *etree.Element {
	if e == nil {
		return nil
	}
	return e.el
}

// etreeEls unwraps a slice of wrapped elements (nil-preserving).
func etreeEls(els []*Element) []*etree.Element {
	if els == nil {
		return nil
	}
	out := make([]*etree.Element, len(els))
	for i, e := range els {
		out[i] = etreeEl(e)
	}
	return out
}
