package c14n

import (
	"cmp"
	"slices"

	"github.com/beevik/etree"
)

// Exclusive XML Canonicalization 1.0 (Exclusive C14N 1.0 §2) shares the
// serialization, escaping, ordering, and attribute handling of inclusive c14n, and differs
// only in namespace emission: it does NOT import ancestor namespace context onto an apex,
// and it renders a namespace declaration only when the prefix is visibly utilized by the
// element (or appears in the InclusiveNamespaces PrefixList) and is not already rendered by
// an output ancestor with the same value. It also performs no xml:* attribute inheritance.

func addUniquePrefix(list []string, p string) []string {
	if slices.Contains(list, p) {
		return list
	}
	return append(list, p)
}

// collectUtilizedPrefixes populates s.utilized with the prefixes el visibly utilizes — its own
// prefix ("" for the default namespace when el is unprefixed) and the prefixes of its prefixed,
// non-namespace attributes — plus any InclusiveNamespaces PrefixList entries. Unprefixed
// attributes are in no namespace and do not utilize the default namespace.
func (s *serializer) collectUtilizedPrefixes(el *etree.Element) []string {
	u := append(s.utilized[:0], el.Space)
	for _, a := range el.Attr {
		if _, _, ok := isNamespaceDecl(a); ok {
			continue
		}
		if a.Space != "" {
			u = addUniquePrefix(u, a.Space)
		}
	}
	for _, p := range s.opts.InclusivePrefixes {
		switch p {
		case "":
			// Not a valid NMTOKEN; only "#default" designates the default namespace.
		case "#default":
			u = addUniquePrefix(u, "") // the default namespace is given inclusive treatment
		default:
			u = addUniquePrefix(u, p)
		}
	}
	s.utilized = u
	return u
}

// renderNamespacesExclusive emits the namespace axis for an element under exclusive c14n and
// records any emitted bindings in s.rendered.
func (s *serializer) renderNamespacesExclusive(el *etree.Element) {
	utilized := s.collectUtilizedPrefixes(el)
	decls := s.decls[:0]

	for _, p := range utilized {
		if p == "xml" {
			continue // xml is implicit and never declared
		}
		if p == "" {
			// Default namespace: rendered (or undeclared as xmlns="") only when utilized and its
			// in-scope value differs from what an output ancestor rendered. A value of "" with a
			// non-empty rendered ancestor default is the genuine xmlns="" undeclaration.
			v, _ := s.scopeLookup("")
			if s.renderedValue("") != v {
				decls = append(decls, nsDecl{"", v})
			}
			continue
		}
		v, ok := s.scopeLookup(p)
		if !ok {
			continue // utilized but unbound: no namespace node to render
		}
		if s.renderedValue(p) != v {
			decls = append(decls, nsDecl{p, v})
		}
	}
	s.decls = decls
	if len(decls) == 0 {
		return
	}
	if len(decls) > 1 {
		slices.SortFunc(decls, func(a, b nsDecl) int { return cmp.Compare(a.prefix, b.prefix) })
	}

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
		s.pushRendered(d.prefix, d.value)
	}
}
