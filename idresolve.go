package xmldsig

import (
	"fmt"

	"github.com/beevik/etree"
)

// defaultIDAttrs are the attribute names recognized as XML IDs for same-document "#id"
// reference resolution: the schema-declared unprefixed "Id" used by the ds/XAdES elements,
// and "xml:id" (etree represents the latter as Space=="xml", Key=="id"). Callers may extend
// this set in the verifier configuration (chunk 8); ID resolution never matches arbitrary
// attributes (docs/spec/core-signature.md §7, security.md §1).
type idAttr struct {
	space string // etree prefix; "xml" for xml:id, "" for unprefixed
	key   string
}

var defaultIDAttrs = []idAttr{
	{"", attrID},  // Id
	{"xml", "id"}, // xml:id
}

// elementHasID reports whether el carries one of the recognized ID attributes equal to id.
func elementHasID(el *etree.Element, id string, attrs []idAttr) bool {
	for _, a := range el.Attr {
		if a.Value != id {
			continue
		}
		for _, idA := range attrs {
			if a.Space == idA.space && a.Key == idA.key {
				return true
			}
		}
	}
	return false
}

// resolveID finds the unique element in root's subtree (root included) whose recognized ID
// attribute equals id. A match count other than one is reported precisely: more than one is a
// hard error (a signature-wrapping vector — INV-DUP-ID-REJECTED), and zero returns
// (nil, nil) so the caller can decide whether a missing target is fatal.
func resolveID(root *etree.Element, id string, attrs []idAttr) (*etree.Element, error) {
	if attrs == nil {
		attrs = defaultIDAttrs
	}
	var found *etree.Element
	var dup bool
	var walk func(*etree.Element)
	walk = func(el *etree.Element) {
		if elementHasID(el, id, attrs) {
			if found != nil {
				dup = true
			}
			found = el
		}
		for _, c := range el.ChildElements() {
			walk(c)
		}
	}
	walk(root)
	if dup {
		return nil, fmt.Errorf("xmldsig: id %q resolves to multiple elements (signature-wrapping risk)", id)
	}
	return found, nil
}
