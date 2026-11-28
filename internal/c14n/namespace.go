// Package c14n implements W3C XML canonicalization: Canonical XML 1.0 and 1.1
// (inclusive) and Exclusive XML Canonicalization 1.0, each with and without comments.
// It operates on a beevik/etree tree and is the byte-deterministic foundation of XML
// signatures (the Canonical XML RECs). The engine is parameterized by Options so
// that the root xmldsig package can wrap it without an import cycle.
package c14n

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/beevik/etree"
)

// ErrRelativeNamespaceURI reports the operation failure required when a document contains a
// relative namespace URI. Canonical XML 1.0/1.1 mandate it directly; Exclusive C14N 1.0 inherits
// the same processing, so all three algorithms fail closed on a relative namespace URI.
var ErrRelativeNamespaceURI = errors.New("c14n: relative namespace URI")

// xmlNamespaceURI is the URI bound implicitly to the reserved xml prefix; it is never
// re-declared as an ordinary namespace node in canonical output.
const (
	xmlNamespaceURI   = "http://www.w3.org/XML/1998/namespace"
	xmlnsNamespaceURI = "http://www.w3.org/2000/xmlns/"
)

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

func isASCIIAlphaNum(c byte) bool {
	return ('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z') || ('0' <= c && c <= '9')
}

func isFastHostByte(c byte) bool {
	return isASCIIAlphaNum(c) || c == '.' || c == '-'
}

func isFastTailByte(c byte) bool {
	if isASCIIAlphaNum(c) {
		return true
	}
	switch c {
	case '/', '-', '.', '_', '~', ':', '#', '+', '=', ',', ';', '!', '$', '&', '\'', '(', ')', '*':
		return true
	default:
		return false
	}
}

// isFastValidAbsURI reports true only for standard ASCII http://, https://, and urn: namespace URIs
// that net/url.Parse is guaranteed to accept with IsAbs() == true without heap allocation. Any URI
// outside this strict subset returns false and falls back to net/url.Parse.
func isFastValidAbsURI(v string) bool {
	var rest string
	switch {
	case strings.HasPrefix(v, "http://"):
		rest = v[len("http://"):]
	case strings.HasPrefix(v, "https://"):
		rest = v[len("https://"):]
	case strings.HasPrefix(v, "urn:"):
		rest = v[len("urn:"):]
		if len(rest) == 0 || !isASCIIAlphaNum(rest[0]) {
			return false
		}
		for i := 1; i < len(rest); i++ {
			if !isFastTailByte(rest[i]) {
				return false
			}
		}
		return true
	default:
		return false
	}
	hostEnd := len(rest)
	for i := 0; i < len(rest); i++ {
		if rest[i] == '/' || rest[i] == '#' {
			hostEnd = i
			break
		}
		if !isFastHostByte(rest[i]) {
			return false
		}
	}
	if hostEnd == 0 {
		return false
	}
	for i := hostEnd; i < len(rest); i++ {
		if !isFastTailByte(rest[i]) {
			return false
		}
	}
	return true
}

func validateAbsoluteNamespaceURI(prefix, value string) error {
	if prefix == "xmlns" || value == xmlnsNamespaceURI {
		return fmt.Errorf("c14n: reserved xmlns namespace declaration for prefix %q", prefix)
	}
	if prefix == "xml" {
		if value != xmlNamespaceURI {
			return fmt.Errorf("c14n: reserved xml prefix bound to %q", value)
		}
		return nil
	}
	if value == xmlNamespaceURI {
		return fmt.Errorf("c14n: reserved XML namespace bound to non-xml prefix %q", prefix)
	}
	if value == "" {
		if prefix != "" {
			return fmt.Errorf("c14n: empty namespace undeclaration xmlns:%s=\"\"", prefix)
		}
		return nil
	}
	if isFastValidAbsURI(value) {
		return nil
	}
	u, err := url.Parse(value)
	if err != nil || !u.IsAbs() {
		return fmt.Errorf("%w %q for prefix %q", ErrRelativeNamespaceURI, value, prefix)
	}
	return nil
}

// validateSubtreeNamespaceURIs validates every xmlns declaration across root and its descendants
// using a stack-backed slice. Called when an excluded subtree (or excluded apex) is skipped so
// relative or reserved namespace URIs anywhere in the input subtree still trigger the mandatory
// C14N §2.1 operation failure.
func validateSubtreeNamespaceURIs(root *etree.Element) error {
	if root == nil {
		return nil
	}
	var stackBuf [64]*etree.Element
	stack := append(stackBuf[:0], root)
	for len(stack) > 0 {
		el := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, a := range el.Attr {
			if p, v, ok := isNamespaceDecl(a); ok {
				if err := validateAbsoluteNamespaceURI(p, v); err != nil {
					return err
				}
			}
		}
		for i := len(el.Child) - 1; i >= 0; i-- {
			if c, ok := el.Child[i].(*etree.Element); ok {
				stack = append(stack, c)
			}
		}
	}
	return nil
}
