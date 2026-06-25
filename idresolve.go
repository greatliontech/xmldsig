package xmldsig

import (
	"fmt"

	"github.com/beevik/etree"
)

// IDAttr names an attribute recognized as an XML ID for same-document "#id" reference
// resolution. Space is the etree prefix ("xml" for xml:id, "" for an unprefixed attribute).
// ID resolution never matches arbitrary attributes (xmldsig-core1 §4.5,
// security.md §1).
type IDAttr struct {
	Space string
	Key   string
}

// defaultIDAttrs are the schema-declared unprefixed "Id" used by the ds/XAdES elements and
// "xml:id". A verifier may register additional names (e.g. SAML's "ID").
var defaultIDAttrs = []IDAttr{
	{"", attrID},  // Id
	{"xml", "id"}, // xml:id
}

// elementHasID reports whether el carries one of the recognized ID attributes equal to id.
func elementHasID(el *etree.Element, id string, attrs []IDAttr) bool {
	for _, a := range el.Attr {
		if a.Value != id {
			continue
		}
		for _, idA := range attrs {
			if a.Space == idA.Space && a.Key == idA.Key {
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
func resolveID(root *etree.Element, id string, attrs []IDAttr) (*etree.Element, error) {
	if root == nil {
		return nil, nil
	}
	if attrs == nil {
		attrs = defaultIDAttrs
	}
	var found *etree.Element
	var dup bool
	stack := []*etree.Element{root}
	for len(stack) > 0 {
		el := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if elementHasID(el, id, attrs) {
			if found != nil {
				dup = true
			}
			found = el
		}
		children := el.ChildElements()
		for i := len(children) - 1; i >= 0; i-- {
			stack = append(stack, children[i])
		}
	}
	if dup {
		return nil, fmt.Errorf("xmldsig: id %q resolves to multiple elements (signature-wrapping risk)", id)
	}
	return found, nil
}
