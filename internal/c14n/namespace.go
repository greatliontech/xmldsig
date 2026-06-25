// Package c14n implements W3C XML canonicalization: Canonical XML 1.0 and 1.1
// (inclusive) and Exclusive XML Canonicalization 1.0, each with and without comments.
// It operates on a beevik/etree tree and is the byte-deterministic foundation of XML
// signatures (the Canonical XML RECs). The engine is parameterized by Options so
// that the root xmldsig package can wrap it without an import cycle.
package c14n

import (
	"errors"
	"fmt"
	"maps"
	"net/url"

	"github.com/beevik/etree"
)

// ErrRelativeNamespaceURI reports the operation failure required when a document contains a
// relative namespace URI. Canonical XML 1.0/1.1 mandate it directly; Exclusive C14N 1.0 inherits
// the same processing, so all three algorithms fail closed on a relative namespace URI.
var ErrRelativeNamespaceURI = errors.New("c14n: relative namespace URI")

// xmlNamespaceURI is the URI bound implicitly to the reserved xml prefix; it is never
// re-declared as an ordinary namespace node in canonical output.
const xmlNamespaceURI = "http://www.w3.org/XML/1998/namespace"

// Version selects the canonicalization algorithm family.
type Version int

const (
	V10       Version = iota // Canonical XML 1.0
	V11                      // Canonical XML 1.1
	Exclusive                // Exclusive XML Canonicalization 1.0
)

// Options configure a canonicalization run.
type Options struct {
	Version      Version
	WithComments bool
	// InclusivePrefixes is the exclusive-c14n InclusiveNamespaces PrefixList: prefixes
	// (and the token "#default" for the default namespace) given inclusive treatment.
	// Ignored for V10/V11.
	InclusivePrefixes []string
	// Excluded removes element subtrees from the node-set: an element in this set, and its
	// descendants, produce no output (their context still does not propagate to siblings).
	// Used by the enveloped-signature transform to remove the ds:Signature. A nil map
	// excludes nothing.
	Excluded map[*etree.Element]bool
}

// nsMap maps a namespace prefix to its bound URI. The empty-string key is the default
// namespace; an empty value for it denotes an explicitly undeclared default (xmlns="").
type nsMap map[string]string

func (m nsMap) clone() nsMap {
	c := make(nsMap, len(m)+2)
	maps.Copy(c, m)
	return c
}

// isNamespaceDecl reports whether an attribute is a namespace declaration, and if so its
// prefix ("" for the default namespace) and bound value.
func isNamespaceDecl(a etree.Attr) (prefix string, value string, ok bool) {
	switch {
	case a.Space == "xmlns": // xmlns:prefix="value"
		return a.Key, a.Value, true
	case a.Space == "" && a.Key == "xmlns": // xmlns="value"
		return "", a.Value, true
	default:
		return "", "", false
	}
}

// localDeclarations returns the namespace declarations written directly on el.
func localDeclarations(el *etree.Element) nsMap {
	m := nsMap{}
	for _, a := range el.Attr {
		if p, v, ok := isNamespaceDecl(a); ok {
			m[p] = v
		}
	}
	return m
}

func validateAbsoluteNamespaceURIs(scope nsMap) error {
	for p, v := range scope {
		if v == "" || p == "xml" {
			continue
		}
		u, err := url.Parse(v)
		if err != nil || !u.IsAbs() {
			return fmt.Errorf("%w %q for prefix %q", ErrRelativeNamespaceURI, v, p)
		}
	}
	return nil
}

// inheritedScope returns the namespace bindings in scope for el from its (out-of-set)
// ancestors only — i.e. excluding el's own declarations. Nearer ancestors win. This is
// the namespace context an apex element of a subset must reckon with: inclusive c14n
// renders these on the apex, exclusive c14n does not. The implicit xml binding is not
// included (it is handled specially during serialization).
func inheritedScope(el *etree.Element) nsMap {
	m := nsMap{}
	for e := el.Parent(); e != nil; e = e.Parent() {
		for _, a := range e.Attr {
			if p, v, ok := isNamespaceDecl(a); ok {
				if _, seen := m[p]; !seen {
					m[p] = v
				}
			}
		}
	}
	return m
}

// resolvePrefix returns the namespace URI bound to a prefix within scope. The reserved
// xml prefix always resolves to the XML namespace; an unbound prefix resolves to "".
func resolvePrefix(scope nsMap, prefix string) string {
	if prefix == "xml" {
		return xmlNamespaceURI
	}
	return scope[prefix]
}
