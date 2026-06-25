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
	err  error
}

func (s *serializer) writeString(str string) { s.buf = append(s.buf, str...) }
func (s *serializer) writeByte(b byte)       { s.buf = append(s.buf, b) }

// writeEscapedText writes text-node content with the C14N text escaping (only & < > and
// carriage return are escaped; Canonical XML 1.0 §3.4).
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
// tab/newline/carriage-return are escaped; Canonical XML 1.0 §3.4).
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
	// Stable sort so that duplicate attributes (same namespace URI and local name — malformed
	// but preserved by the parser, see docs/spec/security.md §5) keep their source order and
	// canonical output stays deterministic (INV-C14N-DETERMINISM).
	sort.SliceStable(attrs, func(i, j int) bool {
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
	if s.err != nil {
		return
	}
	elScope := parentScope.clone()
	maps.Copy(elScope, localDeclarations(el))
	// A relative namespace URI in scope is an operation failure for ALL THREE algorithms.
	// Canonical XML 1.0/1.1 mandate it, and Exclusive C14N 1.0 §2 inherits that processing
	// (only namespace rendering and xml:* inheritance are excepted) — libxml2 rejects relative
	// namespace URIs under exclusive too, whether the prefix is utilized, unutilized, locally
	// declared, or inherited from an out-of-set ancestor. A relative URI is base-URI-dependent,
	// so admitting one lets a signed subtree's canonical form change with its document context
	// (a relocation/substitution surface canonicalization exists to close).
	if err := validateAbsoluteNamespaceURIs(elScope); err != nil {
		s.err = err
		return
	}

	name := qname(el.Space, el.Tag)
	s.writeByte('<')
	s.writeString(name)

	var childRendered nsMap
	if s.opts.Version == Exclusive {
		childRendered = s.renderNamespacesExclusive(el, elScope, rendered)
	} else {
		childRendered = s.renderNamespaces(elScope, rendered)
	}
	s.writeAttributes(el, elScope, isApex)

	s.writeByte('>')
	for _, child := range el.Child {
		switch c := child.(type) {
		case *etree.Element:
			if s.opts.Excluded[c] {
				continue // excluded subtree (e.g. the enveloped ds:Signature)
			}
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
// superfluous-namespace rule, Canonical XML 1.0 §2.4).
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

// writeAttributes emits the (non-namespace) attribute axis in canonical order. At the apex
// of a subset, xml:* attributes inherited from out-of-set ancestors are folded in per the
// version's rules (V10 simple-inherits all; V11 categorizes — see apexXMLFixup).
func (s *serializer) writeAttributes(el *etree.Element, elScope nsMap, isApex bool) {
	var add []etree.Attr
	var suppress map[string]bool
	if isApex && s.opts.Version != Exclusive {
		// Exclusive c14n performs no xml:* inheritance onto the apex.
		add, suppress = s.apexXMLFixup(el)
	}

	var attrs []c14nAttr
	for _, a := range el.Attr {
		if _, _, ok := isNamespaceDecl(a); ok {
			continue
		}
		if a.Space == "xml" && suppress[a.Key] {
			continue // replaced by a fixed-up value in add
		}
		uri := ""
		if a.Space != "" {
			uri = resolvePrefix(elScope, a.Space)
		}
		attrs = append(attrs, c14nAttr{uri: uri, local: a.Key, qname: qname(a.Space, a.Key), value: a.Value})
	}
	for _, a := range add {
		attrs = append(attrs, c14nAttr{uri: xmlNamespaceURI, local: a.Key, qname: qname("xml", a.Key), value: a.Value})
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

// apexXMLFixup computes the xml:* attribute fix-up applied at an apex element whose
// ancestors are out of the node-set. It returns the attributes to add and the set of the
// apex's own xml:* local names to suppress (replaced by an added value).
//
// V10 (legacy): every xml:* attribute is simple-inheritable — the nearest ancestor value of
// each name not already on the apex is supplied; nothing is suppressed.
//
// V11: xml:lang and xml:space are simple-inheritable; xml:id is not inherited; xml:base is
// joined from omitted-ancestor values and the apex's own via joinXMLBase (replacing the
// apex's own); any other xml:* attribute is treated as ordinary (not inherited).
func (s *serializer) apexXMLFixup(el *etree.Element) (add []etree.Attr, suppress map[string]bool) {
	suppress = map[string]bool{}
	if s.opts.Version != V11 {
		return s.inheritedXMLAttrsV10(el), suppress
	}
	for _, name := range []string{"lang", "space"} {
		if hasXMLAttr(el, name) {
			continue
		}
		if v, ok := nearestAncestorXMLAttr(el, name); ok {
			add = append(add, etree.Attr{Space: "xml", Key: name, Value: v})
		}
	}
	// xml:base fix-up: only if at least one omitted ancestor carried xml:base.
	if bases := ancestorXMLBases(el); len(bases) > 0 {
		if own, ok := ownXMLAttr(el, "base"); ok {
			bases = append(bases, own)
		}
		suppress["base"] = true // the apex's own xml:base is replaced (or dropped)
		if joined := joinXMLBase(bases); joined != "" {
			add = append(add, etree.Attr{Space: "xml", Key: "base", Value: joined})
		}
	}
	return add, suppress
}

// inheritedXMLAttrsV10 returns every xml:* attribute (nearest wins) in scope from out-of-set
// ancestors that is not already on el — the Canonical XML 1.0 simple-inheritable behavior.
func (s *serializer) inheritedXMLAttrsV10(el *etree.Element) []etree.Attr {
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

// hasXMLAttr reports whether el has an xml:<local> attribute.
func hasXMLAttr(el *etree.Element, local string) bool {
	_, ok := ownXMLAttr(el, local)
	return ok
}

// ownXMLAttr returns el's own xml:<local> attribute value.
func ownXMLAttr(el *etree.Element, local string) (string, bool) {
	for _, a := range el.Attr {
		if a.Space == "xml" && a.Key == local {
			return a.Value, true
		}
	}
	return "", false
}

// nearestAncestorXMLAttr returns the nearest ancestor's xml:<local> attribute value.
func nearestAncestorXMLAttr(el *etree.Element, local string) (string, bool) {
	for e := el.Parent(); e != nil; e = e.Parent() {
		if v, ok := ownXMLAttr(e, local); ok {
			return v, true
		}
	}
	return "", false
}

// ancestorXMLBases returns the xml:base values of el's ancestors that carry one, in document
// order (outermost first). In the full-subtree node-set these ancestors are all omitted.
func ancestorXMLBases(el *etree.Element) []string {
	var rev []string
	for e := el.Parent(); e != nil; e = e.Parent() {
		if v, ok := ownXMLAttr(e, "base"); ok {
			rev = append(rev, v)
		}
	}
	// rev is innermost-first; reverse to document order (outermost first).
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev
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
