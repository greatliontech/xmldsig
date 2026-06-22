package c14n

import (
	"sort"

	"github.com/beevik/etree"
)

// Exclusive XML Canonicalization 1.0 (docs/spec/canonicalization.md §7) shares the
// serialization, escaping, ordering, and attribute handling of inclusive c14n, and differs
// only in namespace emission: it does NOT import ancestor namespace context onto an apex,
// and it renders a namespace declaration only when the prefix is visibly utilized by the
// element (or appears in the InclusiveNamespaces PrefixList) and is not already rendered by
// an output ancestor with the same value. It also performs no xml:* attribute inheritance.

// visiblyUtilizedPrefixes returns the prefixes an element visibly utilizes: its own prefix
// (the empty string for the default namespace when the element is unprefixed) and the
// prefixes of its prefixed, non-namespace attributes. Unprefixed attributes are in no
// namespace and do not utilize the default namespace.
func visiblyUtilizedPrefixes(el *etree.Element) map[string]bool {
	u := map[string]bool{el.Space: true}
	for _, a := range el.Attr {
		if _, _, ok := isNamespaceDecl(a); ok {
			continue
		}
		if a.Space != "" {
			u[a.Space] = true
		}
	}
	return u
}

// renderNamespacesExclusive emits the namespace axis for an element under exclusive c14n and
// returns the rendered-binding set to pass to its children.
func (s *serializer) renderNamespacesExclusive(el *etree.Element, elScope, rendered nsMap) nsMap {
	utilized := visiblyUtilizedPrefixes(el)
	for _, p := range s.opts.InclusivePrefixes {
		switch p {
		case "":
			// Not a valid NMTOKEN; only "#default" designates the default namespace.
		case "#default":
			utilized[""] = true // the default namespace is given inclusive treatment
		default:
			utilized[p] = true
		}
	}

	type decl struct{ prefix, value string }
	var decls []decl

	// Default namespace: rendered (or undeclared as xmlns="") only when utilized and its
	// in-scope value differs from what an output ancestor rendered. A value of "" with a
	// non-empty rendered ancestor default is the genuine xmlns="" undeclaration.
	if utilized[""] {
		v := elScope[""]
		if rendered[""] != v {
			decls = append(decls, decl{"", v})
		}
	}

	for p := range utilized {
		if p == "" || p == "xml" {
			continue // default handled above; xml is implicit and never declared
		}
		v, ok := elScope[p]
		if !ok {
			continue // utilized but unbound: no namespace node to render
		}
		if rendered[p] != v {
			decls = append(decls, decl{p, v})
		}
	}

	sort.Slice(decls, func(i, j int) bool { return decls[i].prefix < decls[j].prefix })

	childRendered := rendered.clone()
	for _, d := range decls {
		if d.prefix == "" {
			s.writeString(` xmlns="`)
		} else {
			s.writeString(" xmlns:")
			s.writeString(d.prefix)
			s.writeString(`="`)
		}
		s.writeEscapedAttr(d.value)
		s.writeByte('"')
		childRendered[d.prefix] = d.value
	}
	return childRendered
}
