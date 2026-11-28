package xmldsig

import (
	"fmt"

	"github.com/beevik/etree"
)

// IDAttr names an attribute recognized as an XML ID for same-document "#id" reference
// resolution. Space is the etree prefix ("xml" for xml:id, "" for an unprefixed attribute).
// ID resolution never matches arbitrary attributes (xmldsig-core1 §4.5,
// docs/specs/security.md §1).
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

func isRecognizedIDAttr(a etree.Attr, attrs []IDAttr) bool {
	if a.Space == "xmlns" || (a.Space == "" && a.Key == "xmlns") {
		return false
	}
	for _, idA := range attrs {
		if a.Space == idA.Space && a.Key == idA.Key {
			return true
		}
	}
	return false
}

// elementIDMatch checks whether el carries a recognized ID attribute equal to id, and reports
// multiID=true when a matching element carries more than one recognized ID attribute (e.g.
// <a Id="x" xml:id="x"/> or <a Id="x" xml:id="y"/>), which creates a parser/resolver differential
// across XML consumers (INV-DUP-ID-REJECTED).
func elementIDMatch(el *etree.Element, id string, attrs []IDAttr) (matched bool, multiID bool) {
	idCount := 0
	for _, a := range el.Attr {
		if isRecognizedIDAttr(a, attrs) {
			idCount++
			if a.Value == id {
				matched = true
			}
		}
	}
	return matched, matched && idCount > 1
}

// elementHasID reports whether el carries a single unambiguous recognized ID attribute equal to id.
func elementHasID(el *etree.Element, id string, attrs []IDAttr) bool {
	if attrs == nil {
		attrs = defaultIDAttrs
	}
	matched, multiID := elementIDMatch(el, id, attrs)
	return matched && !multiID
}

// resolveID finds the unique element in root's subtree (root included) whose recognized ID
// attribute equals id. A match count other than one, or a matched element carrying multiple
// recognized ID attributes, is a hard error (a signature-wrapping vector — INV-DUP-ID-REJECTED);
// zero matches returns (nil, nil) so the caller can decide whether a missing target is fatal.
func resolveID(root *etree.Element, id string, attrs []IDAttr) (*etree.Element, error) {
	if root == nil {
		return nil, nil
	}
	if attrs == nil {
		attrs = defaultIDAttrs
	}
	var found *etree.Element
	var dup bool
	var stackBuf [64]*etree.Element
	stack := append(stackBuf[:0], root)
	for len(stack) > 0 {
		el := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		matched, multiID := elementIDMatch(el, id, attrs)
		if multiID {
			return nil, fmt.Errorf("xmldsig: element <%s> carries multiple ID attributes matching %q (signature-wrapping risk)", el.Tag, id)
		}
		if matched {
			if found != nil {
				dup = true
			}
			found = el
		}
		for i := len(el.Child) - 1; i >= 0; i-- {
			if c, ok := el.Child[i].(*etree.Element); ok {
				stack = append(stack, c)
			}
		}
	}
	if dup {
		return nil, fmt.Errorf("xmldsig: id %q resolves to multiple elements (signature-wrapping risk)", id)
	}
	return found, nil
}
