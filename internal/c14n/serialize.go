package c14n

import (
	"maps"
	"sort"

	"github.com/beevik/etree"
)

// serializer accumulates canonical output for one canonicalization run.
type serializer struct {
	opts Options
	buf  []byte
}

func (s *serializer) writeString(str string) { s.buf = append(s.buf, str...) }
func (s *serializer) writeByte(b byte)       { s.buf = append(s.buf, b) }

// writeEscapedText writes text-node content with the C14N text escaping (only & < > and
// carriage return are escaped; docs/spec/canonicalization.md §4).
func (s *serializer) writeEscapedText(text string) {
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '&':
			s.writeString("&amp;")
		case '<':
			s.writeString("&lt;")
		case '>':
			s.writeString("&gt;")
		case '\r':
			s.writeString("&#xD;")
		default:
			s.writeByte(text[i])
		}
	}
}

// writeEscapedAttr writes an attribute value with the C14N attribute escaping (& < " and
// tab/newline/carriage-return are escaped; docs/spec/canonicalization.md §4).
func (s *serializer) writeEscapedAttr(val string) {
	for i := 0; i < len(val); i++ {
		switch val[i] {
		case '&':
			s.writeString("&amp;")
		case '<':
			s.writeString("&lt;")
		case '"':
			s.writeString("&quot;")
		case '\t':
			s.writeString("&#x9;")
		case '\n':
			s.writeString("&#xA;")
		case '\r':
			s.writeString("&#xD;")
		default:
			s.writeByte(val[i])
		}
	}
}

// qname renders a qualified name from an etree prefix (Space) and local name.
func qname(prefix, local string) string {
	if prefix == "" {
		return local
	}
	return prefix + ":" + local
}

// c14nAttr is an attribute prepared for canonical ordering: sorted by namespace URI then
// local name, emitted with its original qualified name.
type c14nAttr struct {
	uri   string
	local string
	qname string
	value string
}

func sortC14NAttrs(attrs []c14nAttr) {
	sort.Slice(attrs, func(i, j int) bool {
		if attrs[i].uri != attrs[j].uri {
			return attrs[i].uri < attrs[j].uri
		}
		return attrs[i].local < attrs[j].local
	})
}

// element serializes el and its subtree. parentScope is the namespace context inherited
// from output ancestors (for the apex, this is its out-of-set ancestors' in-scope
// bindings); rendered is the set of namespace bindings already emitted by output
// ancestors. isApex marks the top element(s) of the node-set, where inclusive c14n
// renders inherited namespace context and (for V10) inherited xml:* attributes.
func (s *serializer) element(el *etree.Element, parentScope, rendered nsMap, isApex bool) {
	elScope := parentScope.clone()
	maps.Copy(elScope, localDeclarations(el))

	name := qname(el.Space, el.Tag)
	s.writeByte('<')
	s.writeString(name)

	childRendered := s.renderNamespaces(elScope, rendered)
	s.writeAttributes(el, elScope, isApex)

	s.writeByte('>')
	for _, child := range el.Child {
		switch c := child.(type) {
		case *etree.Element:
			s.element(c, elScope, childRendered, false)
		case *etree.CharData:
			s.writeEscapedText(c.Data)
		case *etree.Comment:
			if s.opts.WithComments {
				s.writeString("<!--")
				s.writeString(c.Data)
				s.writeString("-->")
			}
		case *etree.ProcInst:
			s.writeProcInst(c)
		}
	}
	s.writeString("</")
	s.writeString(name)
	s.writeByte('>')
}

// renderNamespaces emits the namespace axis for an element under inclusive c14n (V10/V11)
// and returns the rendered-binding set to pass to its children. A binding is emitted iff
// it is not already in scope from an output ancestor with the same value (the
// superfluous-namespace rule, docs/spec/canonicalization.md §5).
func (s *serializer) renderNamespaces(elScope, rendered nsMap) nsMap {
	type decl struct{ prefix, value string }
	var decls []decl
	for p, v := range elScope {
		if p == "xml" {
			continue // implicit binding, never re-declared
		}
		if p == "" {
			// Default namespace: emit a real declaration when it changes, or an
			// xmlns="" undeclaration when an ancestor's default must be cancelled.
			cur := rendered[""]
			if v == "" {
				if cur != "" {
					decls = append(decls, decl{"", ""})
				}
			} else if cur != v {
				decls = append(decls, decl{"", v})
			}
			continue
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

// writeAttributes emits the (non-namespace) attribute axis in canonical order. At the
// apex of a subset, inherited xml:* attributes are folded in per the version's rules.
func (s *serializer) writeAttributes(el *etree.Element, elScope nsMap, isApex bool) {
	var attrs []c14nAttr
	for _, a := range el.Attr {
		if _, _, ok := isNamespaceDecl(a); ok {
			continue
		}
		uri := ""
		if a.Space != "" {
			uri = resolvePrefix(elScope, a.Space)
		}
		attrs = append(attrs, c14nAttr{uri: uri, local: a.Key, qname: qname(a.Space, a.Key), value: a.Value})
	}
	if isApex {
		for _, a := range s.inheritedXMLAttrs(el) {
			attrs = append(attrs, c14nAttr{
				uri: xmlNamespaceURI, local: a.Key, qname: qname("xml", a.Key), value: a.Value,
			})
		}
	}
	sortC14NAttrs(attrs)
	for _, a := range attrs {
		s.writeByte(' ')
		s.writeString(a.qname)
		s.writeString(`="`)
		s.writeEscapedAttr(a.value)
		s.writeByte('"')
	}
}

// inheritedXMLAttrs returns the xml:* attributes inherited onto an apex element from its
// out-of-set ancestors. Under Canonical XML 1.0 every xml:* attribute is simple-
// inheritable: the nearest ancestor value of each name not already present on the apex is
// supplied. (V11's categorized handling lands in chunk 3.)
func (s *serializer) inheritedXMLAttrs(el *etree.Element) []etree.Attr {
	present := map[string]bool{}
	for _, a := range el.Attr {
		if a.Space == "xml" {
			present[a.Key] = true
		}
	}
	var out []etree.Attr
	for e := el.Parent(); e != nil; e = e.Parent() {
		for _, a := range e.Attr {
			if a.Space == "xml" && !present[a.Key] {
				present[a.Key] = true
				out = append(out, a)
			}
		}
	}
	return out
}

// writeProcInst emits a processing instruction: <?target?> or <?target data?>.
func (s *serializer) writeProcInst(pi *etree.ProcInst) {
	s.writeString("<?")
	s.writeString(pi.Target)
	if pi.Inst != "" {
		s.writeByte(' ')
		s.writeString(pi.Inst)
	}
	s.writeString("?>")
}
