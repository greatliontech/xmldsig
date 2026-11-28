package c14n

import (
	"cmp"
	"slices"

	"github.com/beevik/etree"
)

type nsDecl struct {
	prefix string
	value  string
}

type nsUndo struct {
	idx     int // >= 0: overwrote slice[idx], restore prevVal; -1: appended, pop last entry
	prevVal string
}

// serializer accumulates canonical output for one canonicalization run, keeping deduplicated
// namespace scope and rendered-prefix tables in inline-backed slices with LIFO undo logs so
// nested elements never heap-allocate namespace maps.
type serializer struct {
	opts         Options
	buf          []byte
	err          error
	decls        []nsDecl
	attrs        []c14nAttr
	utilized     []string
	scope        []nsDecl
	scopeUndo    []nsUndo
	rendered     []nsDecl
	renderedUndo []nsUndo

	declsBuf        [8]nsDecl
	attrsBuf        [16]c14nAttr
	utilizedBuf     [8]string
	scopeBuf        [16]nsDecl
	scopeUndoBuf    [32]nsUndo
	renderedBuf     [16]nsDecl
	renderedUndoBuf [32]nsUndo
}

func (s *serializer) init(opts Options, capHint int) {
	s.opts = opts
	if capHint > 0 {
		s.buf = make([]byte, 0, capHint)
	}
	s.decls = s.declsBuf[:0]
	s.attrs = s.attrsBuf[:0]
	s.utilized = s.utilizedBuf[:0]
	s.scope = s.scopeBuf[:0]
	s.scopeUndo = s.scopeUndoBuf[:0]
	s.rendered = s.renderedBuf[:0]
	s.renderedUndo = s.renderedUndoBuf[:0]
}

func (s *serializer) resetNamespaceState() {
	s.scope = s.scope[:0]
	s.scopeUndo = s.scopeUndo[:0]
	s.rendered = s.rendered[:0]
	s.renderedUndo = s.renderedUndo[:0]
}

// loadInheritedScope initializes s.scope with the namespace bindings in scope for el from its
// out-of-set ancestors (nearest ancestor wins; reverse attribute scan matches pushScope's
// last-attribute-wins order on programmatic trees) while validating every ancestor xmlns
// declaration, including shadowed ones (Canonical XML 1.0/1.1 §2.1).
func (s *serializer) loadInheritedScope(el *etree.Element) {
	s.resetNamespaceState()
	for e := el.Parent(); e != nil; e = e.Parent() {
		for i := len(e.Attr) - 1; i >= 0; i-- {
			if p, v, ok := isNamespaceDecl(e.Attr[i]); ok {
				if err := validateAbsoluteNamespaceURI(p, v); err != nil {
					s.err = err
					return
				}
				if _, seen := s.scopeLookup(p); !seen {
					s.scope = append(s.scope, nsDecl{prefix: p, value: v})
				}
			}
		}
	}
}

func (s *serializer) scopeLookup(prefix string) (string, bool) {
	for i := range s.scope {
		if s.scope[i].prefix == prefix {
			return s.scope[i].value, true
		}
	}
	return "", false
}

func (s *serializer) resolvePrefix(prefix string) string {
	if prefix == "xml" {
		return xmlNamespaceURI
	}
	v, _ := s.scopeLookup(prefix)
	return v
}

func (s *serializer) pushScope(prefix, value string) {
	for i := range s.scope {
		if s.scope[i].prefix == prefix {
			s.scopeUndo = append(s.scopeUndo, nsUndo{idx: i, prevVal: s.scope[i].value})
			s.scope[i].value = value
			return
		}
	}
	s.scopeUndo = append(s.scopeUndo, nsUndo{idx: -1})
	s.scope = append(s.scope, nsDecl{prefix: prefix, value: value})
}

func (s *serializer) popScope(mark int) {
	for i := len(s.scopeUndo) - 1; i >= mark; i-- {
		u := s.scopeUndo[i]
		if u.idx >= 0 {
			s.scope[u.idx].value = u.prevVal
		} else {
			s.scope = s.scope[:len(s.scope)-1]
		}
	}
	s.scopeUndo = s.scopeUndo[:mark]
}

func (s *serializer) renderedValue(prefix string) string {
	for i := range s.rendered {
		if s.rendered[i].prefix == prefix {
			return s.rendered[i].value
		}
	}
	return ""
}

func (s *serializer) pushRendered(prefix, value string) {
	for i := range s.rendered {
		if s.rendered[i].prefix == prefix {
			s.renderedUndo = append(s.renderedUndo, nsUndo{idx: i, prevVal: s.rendered[i].value})
			s.rendered[i].value = value
			return
		}
	}
	s.renderedUndo = append(s.renderedUndo, nsUndo{idx: -1})
	s.rendered = append(s.rendered, nsDecl{prefix: prefix, value: value})
}

func (s *serializer) popRendered(mark int) {
	for i := len(s.renderedUndo) - 1; i >= mark; i-- {
		u := s.renderedUndo[i]
		if u.idx >= 0 {
			s.rendered[u.idx].value = u.prevVal
		} else {
			s.rendered = s.rendered[:len(s.rendered)-1]
		}
	}
	s.renderedUndo = s.renderedUndo[:mark]
}

func (s *serializer) writeString(str string) { s.buf = append(s.buf, str...) }
func (s *serializer) writeByte(b byte)       { s.buf = append(s.buf, b) }

func (s *serializer) writeQName(space, local string) {
	if space != "" {
		s.writeString(space)
		s.writeByte(':')
	}
	s.writeString(local)
}

// writeEscapedText writes text-node content with the C14N text escaping (only & < > and
// carriage return are escaped; Canonical XML 1.0 §3.4).
func (s *serializer) writeEscapedText(text string) {
	start := 0
	for i := 0; i < len(text); i++ {
		var esc string
		switch text[i] {
		case '&':
			esc = "&amp;"
		case '<':
			esc = "&lt;"
		case '>':
			esc = "&gt;"
		case '\r':
			esc = "&#xD;"
		default:
			continue
		}
		s.writeString(text[start:i])
		s.writeString(esc)
		start = i + 1
	}
	s.writeString(text[start:])
}

// writeEscapedAttr writes an attribute value with the C14N attribute escaping (& < " and
// tab/newline/carriage-return are escaped; Canonical XML 1.0 §3.4).
func (s *serializer) writeEscapedAttr(val string) {
	start := 0
	for i := 0; i < len(val); i++ {
		var esc string
		switch val[i] {
		case '&':
			esc = "&amp;"
		case '<':
			esc = "&lt;"
		case '"':
			esc = "&quot;"
		case '\t':
			esc = "&#x9;"
		case '\n':
			esc = "&#xA;"
		case '\r':
			esc = "&#xD;"
		default:
			continue
		}
		s.writeString(val[start:i])
		s.writeString(esc)
		start = i + 1
	}
	s.writeString(val[start:])
}

// c14nAttr is an attribute prepared for canonical ordering: sorted by namespace URI then
// local name, emitted with its original qualified name.
type c14nAttr struct {
	uri   string
	space string
	local string
	value string
}

func sortC14NAttrs(attrs []c14nAttr) {
	if len(attrs) <= 1 {
		return
	}
	slices.SortFunc(attrs, func(a, b c14nAttr) int {
		if c := cmp.Compare(a.uri, b.uri); c != 0 {
			return c
		}
		if c := cmp.Compare(a.local, b.local); c != 0 {
			return c
		}
		if c := cmp.Compare(a.space, b.space); c != 0 {
			return c
		}
		return cmp.Compare(a.value, b.value)
	})
}

// element serializes el and its subtree using s.scope and s.rendered, restoring both stacks to
// their exact caller state before returning. isApex marks the top element(s) of the node-set,
// where inclusive c14n renders inherited namespace context and (for V10/V11) inherited xml:*
// attributes.
func (s *serializer) element(el *etree.Element, isApex bool) {
	if s.err != nil {
		return
	}
	scopeMark := len(s.scopeUndo)
	renderedMark := len(s.renderedUndo)

	// Relative namespace URIs are an operation failure for all three C14N algorithms (§2.1):
	// ancestor declarations were already validated (by loadInheritedScope at the apex, or parent
	// element calls on descendants), and every local xmlns declaration is validated here before
	// pushScope so neither apex shadowing nor duplicate programmatic attributes can mask one.
	for _, a := range el.Attr {
		if p, v, ok := isNamespaceDecl(a); ok {
			if err := validateAbsoluteNamespaceURI(p, v); err != nil {
				s.err = err
				s.popScope(scopeMark)
				return
			}
			s.pushScope(p, v)
		}
	}

	s.writeByte('<')
	s.writeQName(el.Space, el.Tag)

	if s.opts.Version == Exclusive {
		s.renderNamespacesExclusive(el)
	} else {
		s.renderNamespaces()
	}
	s.writeAttributes(el, isApex)

	s.writeByte('>')
	for _, child := range el.Child {
		switch c := child.(type) {
		case *etree.Element:
			if s.opts.Excluded[c] {
				if err := validateSubtreeNamespaceURIs(c); err != nil {
					s.err = err
					s.popRendered(renderedMark)
					s.popScope(scopeMark)
					return
				}
				continue // excluded subtree (e.g. the enveloped ds:Signature)
			}
			s.element(c, false)
			if s.err != nil {
				s.popRendered(renderedMark)
				s.popScope(scopeMark)
				return
			}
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
	s.writeQName(el.Space, el.Tag)
	s.writeByte('>')

	s.popRendered(renderedMark)
	s.popScope(scopeMark)
}

// renderNamespaces emits the namespace axis for an element under inclusive c14n (V10/V11)
// and records any emitted bindings in s.rendered. A binding is emitted iff it is not already
// in scope from an output ancestor with the same value (Canonical XML 1.0 §2.4).
func (s *serializer) renderNamespaces() {
	decls := s.decls[:0]
	for i := range s.scope {
		p, v := s.scope[i].prefix, s.scope[i].value
		if p == "xml" {
			continue // implicit binding, never re-declared
		}
		if p == "" {
			// Default namespace: emit a real declaration when it changes, or an
			// xmlns="" undeclaration when an ancestor's default must be cancelled.
			cur := s.renderedValue("")
			if v == "" {
				if cur != "" {
					decls = append(decls, nsDecl{"", ""})
				}
			} else if cur != v {
				decls = append(decls, nsDecl{"", v})
			}
			continue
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

// writeAttributes emits the (non-namespace) attribute axis in canonical order. At the apex
// of a subset, xml:* attributes inherited from out-of-set ancestors are folded in per the
// version's rules (V10 simple-inherits all; V11 categorizes — see apexXMLFixup).
func (s *serializer) writeAttributes(el *etree.Element, isApex bool) {
	var add []etree.Attr
	var suppress map[string]bool
	if isApex && s.opts.Version != Exclusive {
		// Exclusive c14n performs no xml:* inheritance onto the apex.
		add, suppress = s.apexXMLFixup(el)
	}

	if len(el.Attr) == 0 && len(add) == 0 {
		return
	}

	attrs := s.attrs[:0]
	for _, a := range el.Attr {
		if _, _, ok := isNamespaceDecl(a); ok {
			continue
		}
		if a.Space == "xml" && suppress[a.Key] {
			continue // replaced by a fixed-up value in add
		}
		uri := ""
		if a.Space != "" {
			uri = s.resolvePrefix(a.Space)
		}
		attrs = append(attrs, c14nAttr{uri: uri, space: a.Space, local: a.Key, value: a.Value})
	}
	for _, a := range add {
		attrs = append(attrs, c14nAttr{uri: xmlNamespaceURI, space: "xml", local: a.Key, value: a.Value})
	}
	s.attrs = attrs

	sortC14NAttrs(attrs)
	for _, a := range attrs {
		s.writeByte(' ')
		s.writeQName(a.space, a.local)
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
	if s.opts.Version != V11 {
		return s.inheritedXMLAttrsV10(el), nil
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
		suppress = map[string]bool{"base": true} // the apex's own xml:base is replaced (or dropped)
		if joined := joinXMLBase(bases); joined != "" {
			add = append(add, etree.Attr{Space: "xml", Key: "base", Value: joined})
		}
	}
	return add, suppress
}

// inheritedXMLAttrsV10 returns every xml:* attribute (nearest wins) in scope from out-of-set
// ancestors that is not already on el — the Canonical XML 1.0 simple-inheritable behavior.
func (s *serializer) inheritedXMLAttrsV10(el *etree.Element) []etree.Attr {
	if el.Parent() == nil {
		return nil
	}
	var present map[string]bool
	for _, a := range el.Attr {
		if a.Space == "xml" {
			if present == nil {
				present = map[string]bool{}
			}
			present[a.Key] = true
		}
	}
	var out []etree.Attr
	for e := el.Parent(); e != nil; e = e.Parent() {
		for _, a := range e.Attr {
			if a.Space == "xml" && !present[a.Key] {
				if present == nil {
					present = map[string]bool{}
				}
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
