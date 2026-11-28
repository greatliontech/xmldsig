package c14n

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"pgregory.net/rapid"

	"github.com/greatliontech/xmldsig/internal/xmltree"
)

// --- Pure map-based reference oracle for differential verification ---

type refNSMap map[string]string

func (m refNSMap) clone() refNSMap {
	c := make(refNSMap, len(m)+1)
	maps.Copy(c, m)
	return c
}

func oracleValidateAbsNS(prefix, value string) error {
	if prefix == "xmlns" || value == xmlnsNamespaceURI {
		return fmt.Errorf("reserved xmlns")
	}
	if prefix == "xml" {
		if value != xmlNamespaceURI {
			return fmt.Errorf("bad xml")
		}
		return nil
	}
	if value == xmlNamespaceURI {
		return fmt.Errorf("xml uri on non-xml prefix")
	}
	if value == "" {
		if prefix != "" {
			return fmt.Errorf("empty prefixed xmlns")
		}
		return nil
	}
	u, err := url.Parse(value)
	if err != nil || !u.IsAbs() {
		return ErrRelativeNamespaceURI
	}
	return nil
}

func oracleInheritedScope(el *etree.Element) (refNSMap, error) {
	var m refNSMap
	for e := el.Parent(); e != nil; e = e.Parent() {
		for i := len(e.Attr) - 1; i >= 0; i-- {
			if p, v, ok := isNamespaceDecl(e.Attr[i]); ok {
				if err := oracleValidateAbsNS(p, v); err != nil {
					return nil, err
				}
				if m == nil {
					m = refNSMap{}
				}
				if _, seen := m[p]; !seen {
					m[p] = v
				}
			}
		}
	}
	return m, nil
}

func oracleValidateSubtree(el *etree.Element) error {
	if el == nil {
		return nil
	}
	for _, a := range el.Attr {
		if p, v, ok := isNamespaceDecl(a); ok {
			if err := oracleValidateAbsNS(p, v); err != nil {
				return err
			}
		}
	}
	for _, tok := range el.Child {
		if c, ok := tok.(*etree.Element); ok {
			if err := oracleValidateSubtree(c); err != nil {
				return err
			}
		}
	}
	return nil
}

func oracleResolvePrefix(scope refNSMap, prefix string) string {
	if prefix == "xml" {
		return xmlNamespaceURI
	}
	return scope[prefix]
}

type oracleSerializer struct {
	opts Options
	buf  []byte
	err  error
}

func (o *oracleSerializer) write(s string) { o.buf = append(o.buf, s...) }
func (o *oracleSerializer) writeB(b byte)  { o.buf = append(o.buf, b) }

func (o *oracleSerializer) writeQName(space, local string) {
	if space != "" {
		o.write(space)
		o.writeB(':')
	}
	o.write(local)
}

func (o *oracleSerializer) writeEscText(text string) {
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '&':
			o.write("&amp;")
		case '<':
			o.write("&lt;")
		case '>':
			o.write("&gt;")
		case '\r':
			o.write("&#xD;")
		default:
			o.writeB(text[i])
		}
	}
}

func (o *oracleSerializer) writeEscAttr(val string) {
	for i := 0; i < len(val); i++ {
		switch val[i] {
		case '&':
			o.write("&amp;")
		case '<':
			o.write("&lt;")
		case '"':
			o.write("&quot;")
		case '\t':
			o.write("&#x9;")
		case '\n':
			o.write("&#xA;")
		case '\r':
			o.write("&#xD;")
		default:
			o.writeB(val[i])
		}
	}
}

func (o *oracleSerializer) writePI(pi *etree.ProcInst) {
	o.write("<?")
	o.write(pi.Target)
	if pi.Inst != "" {
		o.writeB(' ')
		o.write(pi.Inst)
	}
	o.write("?>")
}

func (o *oracleSerializer) element(el *etree.Element, parentScope, rendered refNSMap, isApex bool) {
	if o.err != nil {
		return
	}
	elScope := parentScope.clone()
	for _, a := range el.Attr {
		if p, v, ok := isNamespaceDecl(a); ok {
			if err := oracleValidateAbsNS(p, v); err != nil {
				o.err = err
				return
			}
			elScope[p] = v
		}
	}

	o.writeB('<')
	o.writeQName(el.Space, el.Tag)

	childRendered := rendered.clone()
	var decls []nsDecl
	if o.opts.Version == Exclusive {
		utilized := []string{el.Space}
		for _, a := range el.Attr {
			if _, _, ok := isNamespaceDecl(a); !ok && a.Space != "" && !slices.Contains(utilized, a.Space) {
				utilized = append(utilized, a.Space)
			}
		}
		for _, p := range o.opts.InclusivePrefixes {
			switch p {
			case "":
			case "#default":
				if !slices.Contains(utilized, "") {
					utilized = append(utilized, "")
				}
			default:
				if !slices.Contains(utilized, p) {
					utilized = append(utilized, p)
				}
			}
		}
		for _, p := range utilized {
			if p == "xml" {
				continue
			}
			if p == "" {
				v := elScope[""]
				if rendered[""] != v {
					decls = append(decls, nsDecl{"", v})
				}
				continue
			}
			v, ok := elScope[p]
			if !ok {
				continue
			}
			if rendered[p] != v {
				decls = append(decls, nsDecl{p, v})
			}
		}
	} else {
		for p, v := range elScope {
			if p == "xml" {
				continue
			}
			if p == "" {
				cur := rendered[""]
				if v == "" {
					if cur != "" {
						decls = append(decls, nsDecl{"", ""})
					}
				} else if cur != v {
					decls = append(decls, nsDecl{"", v})
				}
				continue
			}
			if rendered[p] != v {
				decls = append(decls, nsDecl{p, v})
			}
		}
	}
	slices.SortFunc(decls, func(a, b nsDecl) int { return cmp.Compare(a.prefix, b.prefix) })
	for _, d := range decls {
		if d.prefix == "" {
			o.write(` xmlns="`)
		} else {
			o.write(" xmlns:")
			o.write(d.prefix)
			o.write(`="`)
		}
		o.writeEscAttr(d.value)
		o.writeB('"')
		childRendered[d.prefix] = d.value
	}

	var tmp serializer
	tmp.opts = o.opts
	var add []etree.Attr
	var suppress map[string]bool
	if isApex && o.opts.Version != Exclusive {
		add, suppress = tmp.apexXMLFixup(el)
	}
	var attrs []c14nAttr
	for _, a := range el.Attr {
		if _, _, ok := isNamespaceDecl(a); ok {
			continue
		}
		if a.Space == "xml" && suppress[a.Key] {
			continue
		}
		uri := ""
		if a.Space != "" {
			uri = oracleResolvePrefix(elScope, a.Space)
		}
		attrs = append(attrs, c14nAttr{uri: uri, space: a.Space, local: a.Key, value: a.Value})
	}
	for _, a := range add {
		attrs = append(attrs, c14nAttr{uri: xmlNamespaceURI, space: "xml", local: a.Key, value: a.Value})
	}
	sortC14NAttrs(attrs)
	for _, a := range attrs {
		o.writeB(' ')
		o.writeQName(a.space, a.local)
		o.write(`="`)
		o.writeEscAttr(a.value)
		o.writeB('"')
	}

	o.writeB('>')
	for _, child := range el.Child {
		switch c := child.(type) {
		case *etree.Element:
			if o.opts.Excluded[c] {
				if err := oracleValidateSubtree(c); err != nil {
					o.err = err
					return
				}
				continue
			}
			o.element(c, elScope, childRendered, false)
			if o.err != nil {
				return
			}
		case *etree.CharData:
			o.writeEscText(c.Data)
		case *etree.Comment:
			if o.opts.WithComments {
				o.write("<!--")
				o.write(c.Data)
				o.write("-->")
			}
		case *etree.ProcInst:
			o.writePI(c)
		}
	}
	o.write("</")
	o.writeQName(el.Space, el.Tag)
	o.writeB('>')
}

func oracleCanonicalize(opts Options, nodes ...*etree.Element) ([]byte, error) {
	if err := validate(opts); err != nil {
		return nil, err
	}
	o := &oracleSerializer{opts: opts}
	for _, n := range nodes {
		if n == nil {
			return nil, errors.New("nil element")
		}
		inhScope, err := oracleInheritedScope(n)
		if err != nil {
			return nil, err
		}
		if isExcludedOrDescendant(n, opts.Excluded) {
			if err := oracleValidateSubtree(n); err != nil {
				return nil, err
			}
			continue
		}
		o.element(n, inhScope, refNSMap{}, true)
		if o.err != nil {
			return nil, o.err
		}
	}
	return o.buf, nil
}

func oracleCanonicalizeDocument(opts Options, doc *etree.Document) ([]byte, error) {
	if err := validate(opts); err != nil {
		return nil, err
	}
	if doc == nil {
		return nil, errors.New("nil doc")
	}
	rootCount := 0
	for i, tok := range doc.Child {
		switch t := tok.(type) {
		case *etree.Element:
			rootCount++
		case *etree.CharData:
			s := t.Data
			if i == 0 && strings.HasPrefix(s, "\xEF\xBB\xBF") {
				s = s[len("\xEF\xBB\xBF"):]
			}
			if !isTopLevelWhitespace(s) {
				return nil, errors.New("non-ws")
			}
		}
	}
	if rootCount != 1 {
		return nil, errors.New("root count")
	}
	o := &oracleSerializer{opts: opts}
	passedRoot := false
	for _, tok := range doc.Child {
		switch t := tok.(type) {
		case *etree.Element:
			passedRoot = true
			if opts.Excluded[t] {
				if err := oracleValidateSubtree(t); err != nil {
					return nil, err
				}
				continue
			}
			o.element(t, refNSMap{}, refNSMap{}, true)
			if o.err != nil {
				return nil, o.err
			}
		case *etree.ProcInst:
			if t.Target == "xml" {
				continue
			}
			if passedRoot {
				o.writeB('\n')
				o.writePI(t)
			} else {
				o.writePI(t)
				o.writeB('\n')
			}
		case *etree.Comment:
			if !opts.WithComments {
				continue
			}
			if passedRoot {
				o.writeB('\n')
				o.write("<!--" + t.Data + "-->")
			} else {
				o.write("<!--" + t.Data + "-->\n")
			}
		}
	}
	return o.buf, nil
}

// --- Structured XML generators ---

var (
	genPrefixes = []string{"p1", "p2", "p3", "ds"}
	genURIs     = []string{
		"http://example.com/ns1",
		"https://example.org/ns2#v1",
		"urn:oasis:names:specification:ubl:schema:xsd:Invoice-2",
		"urn:oid:1.2.840.10045.3.1.7",
		"ftp://files.example.com/schema/v1",
		"http://example.com/space%20ns",
	}
	genTags      = []string{"Invoice", "Line", "Amount", "Item", "Party", "Header"}
	genAttrNames = []string{"id", "code", "currency", "kind", "flag"}
	genPayloads  = []string{
		"",
		"plain",
		"a & b < c > d \"q\" 's'",
		"line1\r\nline2\tindent\rcr",
		"Factura € 121.00 — España",
	}
)

type generatedTree struct {
	doc   *etree.Document
	elems []*etree.Element
}

func drawXMLTree(t *rapid.T, allowUnboundPrefix bool) generatedTree {
	doc := etree.NewDocument()
	var elems []*etree.Element

	if rapid.Bool().Draw(t, "leadingComment") {
		doc.CreateComment(rapid.SampledFrom([]string{" pre ", "header comment", ""}).Draw(t, "preComment"))
	}
	if rapid.Bool().Draw(t, "leadingPI") {
		doc.CreateProcInst("style-pi", rapid.SampledFrom([]string{"", "type=\"text/xsl\""}).Draw(t, "prePI"))
	}

	var buildElem func(depth int, inScope map[string]string) *etree.Element
	buildElem = func(depth int, inScope map[string]string) *etree.Element {
		curScope := maps.Clone(inScope)
		if curScope == nil {
			curScope = map[string]string{}
		}

		// Local xmlns declarations (default + prefixed).
		var nsAttrs []etree.Attr
		if depth == 0 || rapid.IntRange(0, 2).Draw(t, "defaultNSChoice") == 0 {
			if depth == 0 || rapid.Bool().Draw(t, "setNonEmptyDefaultNS") {
				u := rapid.SampledFrom(genURIs).Draw(t, "defaultURI")
				nsAttrs = append(nsAttrs, etree.Attr{Key: "xmlns", Value: u})
				curScope[""] = u
			} else {
				// Explicit xmlns="" undeclaration!
				nsAttrs = append(nsAttrs, etree.Attr{Key: "xmlns", Value: ""})
				curScope[""] = ""
			}
		}
		for _, p := range genPrefixes {
			if rapid.IntRange(0, 2).Draw(t, "decl_"+p) == 0 {
				u := rapid.SampledFrom(genURIs).Draw(t, "uri_"+p)
				nsAttrs = append(nsAttrs, etree.Attr{Space: "xmlns", Key: p, Value: u})
				curScope[p] = u
			}
		}

		var boundPrefixes []string
		for p, v := range curScope {
			if p != "" && v != "" {
				boundPrefixes = append(boundPrefixes, p)
			}
		}
		slices.Sort(boundPrefixes)

		elSpace := ""
		if len(boundPrefixes) > 0 && rapid.Bool().Draw(t, "usePrefixedElem") {
			elSpace = rapid.SampledFrom(boundPrefixes).Draw(t, "elemPrefix")
		} else if allowUnboundPrefix && rapid.IntRange(0, 9).Draw(t, "unboundElemChance") == 0 {
			elSpace = "unbound"
		}
		tag := rapid.SampledFrom(genTags).Draw(t, "tag")
		el := etree.NewElement(tag)
		el.Space = elSpace
		el.Attr = append(el.Attr, nsAttrs...)

		// Non-namespace attributes with guaranteed unique QName and expanded {URI, local}.
		usedQName := map[string]bool{}
		usedExpanded := map[string]bool{}
		attrCount := rapid.IntRange(0, 4).Draw(t, "attrCount")
		for i := 0; i < attrCount; i++ {
			aSpace := ""
			if len(boundPrefixes) > 0 && rapid.Bool().Draw(t, "prefixedAttr") {
				aSpace = rapid.SampledFrom(boundPrefixes).Draw(t, "attrPrefix")
			}
			aKey := rapid.SampledFrom(genAttrNames).Draw(t, "attrKey")
			qname := aSpace + ":" + aKey
			expURI := ""
			if aSpace != "" {
				expURI = curScope[aSpace]
			}
			expKey := expURI + "|" + aKey
			if usedQName[qname] || (expURI != "" && usedExpanded[expKey]) {
				continue
			}
			usedQName[qname] = true
			if expURI != "" {
				usedExpanded[expKey] = true
			}
			val := rapid.SampledFrom(genPayloads).Draw(t, "attrVal")
			el.Attr = append(el.Attr, etree.Attr{Space: aSpace, Key: aKey, Value: val})
		}

		// Optional xml:* attributes to exercise V10 vs V11 vs Exclusive inheritance rules.
		if rapid.IntRange(0, 3).Draw(t, "xmlLang") == 0 {
			el.Attr = append(el.Attr, etree.Attr{Space: "xml", Key: "lang", Value: rapid.SampledFrom([]string{"en", "es", "fr"}).Draw(t, "langVal")})
		}
		if rapid.IntRange(0, 4).Draw(t, "xmlSpace") == 0 {
			el.Attr = append(el.Attr, etree.Attr{Space: "xml", Key: "space", Value: rapid.SampledFrom([]string{"preserve", "default"}).Draw(t, "spaceVal")})
		}
		if rapid.IntRange(0, 4).Draw(t, "xmlID") == 0 {
			el.Attr = append(el.Attr, etree.Attr{Space: "xml", Key: "id", Value: fmt.Sprintf("xid_%d", len(elems))})
		}
		if rapid.IntRange(0, 4).Draw(t, "xmlBase") == 0 {
			el.Attr = append(el.Attr, etree.Attr{Space: "xml", Key: "base", Value: rapid.SampledFrom([]string{"http://host.example/dir/base", "sub/child/", "../sibling"}).Draw(t, "baseVal")})
		}

		elems = append(elems, el)

		if rapid.Bool().Draw(t, "hasLeadingText") {
			el.CreateText(rapid.SampledFrom(genPayloads).Draw(t, "textVal"))
		}
		if rapid.IntRange(0, 4).Draw(t, "hasInnerComment") == 0 {
			el.CreateComment(" inner comment ")
		}
		if rapid.IntRange(0, 5).Draw(t, "hasInnerPI") == 0 {
			el.CreateProcInst("proc", "k=v")
		}
		if depth < 3 {
			childCount := rapid.IntRange(0, 3).Draw(t, "childCount")
			for i := 0; i < childCount; i++ {
				c := buildElem(depth+1, curScope)
				el.AddChild(c)
			}
		}
		if rapid.IntRange(0, 3).Draw(t, "hasTrailingText") == 0 {
			el.CreateText(rapid.SampledFrom(genPayloads).Draw(t, "tailText"))
		}
		return el
	}

	root := buildElem(0, nil)
	doc.AddChild(root)

	if rapid.Bool().Draw(t, "trailingComment") {
		doc.CreateComment(" post ")
	}
	if rapid.IntRange(0, 3).Draw(t, "trailingPI") == 0 {
		doc.CreateProcInst("post-pi", "")
	}
	return generatedTree{doc: doc, elems: elems}
}

func TestPropertyC14NIdempotence(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		gt := drawXMLTree(t, false)
		for _, ver := range []Version{V10, V11, Exclusive} {
			for _, withComments := range []bool{false, true} {
				opts := Options{
					Version:           ver,
					WithComments:      withComments,
					InclusivePrefixes: []string{"#default", "p1"},
				}
				out1, err := CanonicalizeDocument(opts, gt.doc)
				if err != nil {
					t.Fatalf("CanonicalizeDocument(v=%d, comments=%v) failed: %v", ver, withComments, err)
				}
				reparsed, err := xmltree.Parse(out1)
				if err != nil {
					t.Fatalf("xmltree.Parse(c14n output) failed: %v\nout1=%s", err, out1)
				}
				out2, err := CanonicalizeDocument(opts, reparsed)
				if err != nil {
					t.Fatalf("second CanonicalizeDocument failed: %v", err)
				}
				if !bytes.Equal(out1, out2) {
					t.Fatalf("C14N not idempotent (v=%d, comments=%v):\nout1=%s\nout2=%s", ver, withComments, out1, out2)
				}
			}
		}
	})
}

func TestPropertyC14NAttrAndNamespaceOrderInvariance(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		gt := drawXMLTree(t, false)
		shuffled := gt.doc.Copy()

		var permuteAttrs func(el *etree.Element)
		permuteAttrs = func(el *etree.Element) {
			if len(el.Attr) > 1 {
				perm := rapid.Permutation(el.Attr).Draw(t, "attrPerm")
				el.Attr = perm
			}
			for _, tok := range el.Child {
				if c, ok := tok.(*etree.Element); ok {
					permuteAttrs(c)
				}
			}
		}
		permuteAttrs(shuffled.Root())

		for _, ver := range []Version{V10, V11, Exclusive} {
			opts := Options{Version: ver, WithComments: true}
			want, err := CanonicalizeDocument(opts, gt.doc)
			if err != nil {
				t.Fatal(err)
			}
			got, err := CanonicalizeDocument(opts, shuffled)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("attribute permutation changed canonical output (v=%d):\n got=%s\nwant=%s", ver, got, want)
			}
		}
	})
}

func TestPropertyC14NDifferentialOracle(t *testing.T) {
	// Anchor case: multi-apex Canonicalize must isolate inherited scope and rendered state across apexes.
	anchorDoc, err := xmltree.ParseString(`<root><a xmlns:p1="http://example.com/a"><c1/></a><b><c2/></b></root>`)
	if err != nil {
		t.Fatal(err)
	}
	c1 := anchorDoc.Root().SelectElement("a").SelectElement("c1")
	c2 := anchorDoc.Root().SelectElement("b").SelectElement("c2")
	gotMulti, err := Canonicalize(Options{Version: V10}, c1, c2)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotMulti) != `<c1 xmlns:p1="http://example.com/a"></c1><c2></c2>` {
		t.Fatalf("multi-apex isolation failed: got %s", gotMulti)
	}

	rapid.Check(t, func(t *rapid.T) {
		gt := drawXMLTree(t, true)
		// Occasionally inject a relative namespace URI onto a random element (which may be
		// shadowed by a child, on an ancestor of an apex, or inside an Excluded subtree) to
		// verify 100% ErrRelativeNamespaceURI parity with the oracle.
		if len(gt.elems) > 0 && rapid.IntRange(0, 5).Draw(t, "injectRelativeNS") == 0 {
			target := gt.elems[rapid.IntRange(0, len(gt.elems)-1).Draw(t, "relNSTarget")]
			target.CreateAttr("xmlns:rel", "relative/namespace/path")
		}
		ver := rapid.SampledFrom([]Version{V10, V11, Exclusive}).Draw(t, "version")
		withComments := rapid.Bool().Draw(t, "withComments")
		var incPrefixes []string
		for _, cand := range []string{"#default", "p1", "p2", "unbound", ""} {
			if rapid.Bool().Draw(t, "inc_"+cand) {
				incPrefixes = append(incPrefixes, cand)
			}
		}
		var excluded map[*etree.Element]bool
		if len(gt.elems) > 1 && rapid.Bool().Draw(t, "hasExcluded") {
			excluded = map[*etree.Element]bool{}
			// Pick 1..2 non-root elements (or occasionally root) to exclude.
			idx := rapid.IntRange(0, len(gt.elems)-1).Draw(t, "exclIdx1")
			excluded[gt.elems[idx]] = true
			if rapid.Bool().Draw(t, "secondExcluded") {
				idx2 := rapid.IntRange(0, len(gt.elems)-1).Draw(t, "exclIdx2")
				excluded[gt.elems[idx2]] = true
			}
		}
		opts := Options{
			Version:           ver,
			WithComments:      withComments,
			InclusivePrefixes: incPrefixes,
			Excluded:          excluded,
		}

		// 1. Whole-document comparison against map-based oracle.
		gotDoc, errGot := CanonicalizeDocument(opts, gt.doc)
		wantDoc, errWant := oracleCanonicalizeDocument(opts, gt.doc)
		if (errGot == nil) != (errWant == nil) {
			t.Fatalf("CanonicalizeDocument error mismatch: got=%v want=%v", errGot, errWant)
		}
		if errGot == nil && !bytes.Equal(gotDoc, wantDoc) {
			t.Fatalf("CanonicalizeDocument mismatch (v=%d):\n got=%s\nwant=%s", ver, gotDoc, wantDoc)
		}

		// 2. Multi-apex subset Canonicalize comparison against map-based oracle.
		apexCount := rapid.IntRange(1, min(3, len(gt.elems))).Draw(t, "apexCount")
		apexes := make([]*etree.Element, apexCount)
		for i := 0; i < apexCount; i++ {
			apexes[i] = gt.elems[rapid.IntRange(0, len(gt.elems)-1).Draw(t, fmt.Sprintf("apex_%d", i))]
		}
		gotSub, errGotSub := Canonicalize(opts, apexes...)
		wantSub, errWantSub := oracleCanonicalize(opts, apexes...)
		if (errGotSub == nil) != (errWantSub == nil) {
			t.Fatalf("Canonicalize subset error mismatch: got=%v want=%v", errGotSub, errWantSub)
		}
		if errGotSub == nil && !bytes.Equal(gotSub, wantSub) {
			t.Fatalf("Canonicalize subset mismatch (v=%d):\n got=%s\nwant=%s", ver, gotSub, wantSub)
		}
	})
}

func TestPropertyValidateAbsoluteNamespaceURIEquivalence(t *testing.T) {
	schemes := []string{"", "http://", "https://", "urn:", "ftp://", "mailto:", "custom+scheme:", "//", "/"}
	mids := []string{
		"",
		"example.com",
		"sub.example-host.org:8080",
		"bad:port:abc",
		"[::1]:8080",
		"[bad-ipv6",
		"oasis:names:tc:SAML:2.0:assertion",
		"//authority-like",
		"relative/path",
		"user@example.com",
	}
	tails := []string{
		"",
		"/",
		"/2000/09/xmldsig#",
		"/a%20b#frag",
		"/bad%ZZescape",
		"/trunc%2",
		"?query=1&b=2",
		"/space in path",
		"/ctl\x00byte",
		"/ctl\x7fbyte",
		"/unicode-ñ",
	}
	prefixes := []string{"", "ds", "xml", "xmlns", "p1"}

	// Deterministic boundary table for the http/https/urn fast-path vs net/url.Parse.
	for _, p := range []string{"", "ds"} {
		for _, u := range []string{
			"http://example.com/bad%ZZescape",
			"https://example.org/trunc%2",
			"http://example.com/ctl\x00byte",
			"http://example.com/ctl\x7fbyte",
			"urn:oasis:names/bad%ZZescape",
			"urn:oasis:names/ctl\x00byte",
			"http://bad:port:abc/path",
			"http://[::1]:8080/ns",
			"http:///path-with-empty-host",
			"relative/ns",
		} {
			gotErr := validateAbsoluteNamespaceURI(p, u)
			wantErr := oracleValidateAbsNS(p, u)
			if (gotErr == nil) != (wantErr == nil) {
				t.Fatalf("anchor validateAbsoluteNamespaceURI(%q, %q): got=%v oracle=%v", p, u, gotErr, wantErr)
			}
		}
	}

	rapid.Check(t, func(t *rapid.T) {
		prefix := rapid.SampledFrom(prefixes).Draw(t, "prefix")
		var uri string
		switch rapid.IntRange(0, 4).Draw(t, "uriKind") {
		case 0:
			uri = xmlNamespaceURI
		case 1:
			uri = xmlnsNamespaceURI
		case 2, 3:
			uri = rapid.SampledFrom(schemes).Draw(t, "scheme") +
				rapid.SampledFrom(mids).Draw(t, "mid") +
				rapid.SampledFrom(tails).Draw(t, "tail")
		default:
			uri = rapid.StringN(0, 48, -1).Draw(t, "raw")
		}

		gotErr := validateAbsoluteNamespaceURI(prefix, uri)
		wantErr := oracleValidateAbsNS(prefix, uri)
		if (gotErr == nil) != (wantErr == nil) {
			t.Fatalf("validateAbsoluteNamespaceURI(%q, %q): got err=%v, oracle err=%v", prefix, uri, gotErr, wantErr)
		}
		if gotErr != nil && errors.Is(wantErr, ErrRelativeNamespaceURI) && !errors.Is(gotErr, ErrRelativeNamespaceURI) {
			t.Fatalf("validateAbsoluteNamespaceURI(%q, %q): got %v, want ErrRelativeNamespaceURI", prefix, uri, gotErr)
		}
	})
}

func TestC14NSingleBufferAllocation(t *testing.T) {
	// Verify that CanonicalizeDocument allocates O(1) objects (the serializer + the output []byte
	// buffer = 2 allocs total) regardless of document element count across V10, V11, and Exclusive.
	buildDoc := func(lines int) *etree.Document {
		var sb strings.Builder
		sb.WriteString(`<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2" xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2" xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">`)
		for i := 0; i < lines; i++ {
			fmt.Fprintf(&sb, `<cac:InvoiceLine><cbc:ID>%d</cbc:ID><cbc:LineExtensionAmount currencyID="EUR">100.00</cbc:LineExtensionAmount></cac:InvoiceLine>`, i)
		}
		sb.WriteString(`</Invoice>`)
		doc, err := xmltree.ParseString(sb.String())
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	smallDoc := buildDoc(10)
	largeDoc := buildDoc(200)
	for _, ver := range []Version{V10, V11, Exclusive} {
		opts := Options{Version: ver}
		smallAllocs := testing.AllocsPerRun(30, func() {
			out, err := CanonicalizeDocument(opts, smallDoc)
			if err != nil || len(out) == 0 {
				t.Fatal(err)
			}
		})
		largeAllocs := testing.AllocsPerRun(30, func() {
			out, err := CanonicalizeDocument(opts, largeDoc)
			if err != nil || len(out) == 0 {
				t.Fatal(err)
			}
		})
		if smallAllocs > 2 || largeAllocs > 2 || smallAllocs != largeAllocs {
			t.Fatalf("version=%d: allocs small=%.1f large=%.1f, want O(1) <= 2", ver, smallAllocs, largeAllocs)
		}
	}
}

func TestC14NShadowedExcludedAndDuplicateRelativeNamespaceURIs(t *testing.T) {
	versions := []Version{V10, V11, Exclusive}

	// 1. Apex local xmlns:p overrides an inherited relative xmlns:p on its parent.
	t.Run("apex_overrides_inherited_relative_ns", func(t *testing.T) {
		doc, err := xmltree.ParseString(`<root xmlns:p="relative/ns"><apex xmlns:p="http://example.com/p"/></root>`)
		if err != nil {
			t.Fatal(err)
		}
		apex := doc.Root().SelectElement("apex")
		for _, ver := range versions {
			if _, err := Canonicalize(Options{Version: ver}, apex); !errors.Is(err, ErrRelativeNamespaceURI) {
				t.Fatalf("version=%d: Canonicalize(apex) = %v, want ErrRelativeNamespaceURI", ver, err)
			}
		}
	})

	// 2. Intermediate ancestor shadows an outer ancestor's relative xmlns:p before the apex.
	t.Run("outer_ancestor_relative_ns_shadowed_by_mid_ancestor", func(t *testing.T) {
		doc, err := xmltree.ParseString(`<root xmlns:p="relative/ns"><mid xmlns:p="http://example.com/p"><apex/></mid></root>`)
		if err != nil {
			t.Fatal(err)
		}
		apex := doc.Root().SelectElement("mid").SelectElement("apex")
		for _, ver := range versions {
			if _, err := Canonicalize(Options{Version: ver}, apex); !errors.Is(err, ErrRelativeNamespaceURI) {
				t.Fatalf("version=%d: Canonicalize(apex) = %v, want ErrRelativeNamespaceURI", ver, err)
			}
		}
	})

	// 3. Excluded subtree (both child excluded in CanonicalizeDocument/Canonicalize and root/apex excluded)
	// carrying a relative namespace URI on itself or a descendant must still fail with ErrRelativeNamespaceURI.
	t.Run("excluded_subtree_relative_ns", func(t *testing.T) {
		doc, err := xmltree.ParseString(`<doc><body/><sig><nested xmlns:p="relative/ns"/></sig></doc>`)
		if err != nil {
			t.Fatal(err)
		}
		sig := doc.Root().SelectElement("sig")
		nested := sig.SelectElement("nested")
		for _, ver := range versions {
			opts := Options{Version: ver, Excluded: map[*etree.Element]bool{sig: true}}
			if _, err := CanonicalizeDocument(opts, doc); !errors.Is(err, ErrRelativeNamespaceURI) {
				t.Fatalf("version=%d: CanonicalizeDocument(excluded sig) = %v, want ErrRelativeNamespaceURI", ver, err)
			}
			if _, err := Canonicalize(opts, doc.Root()); !errors.Is(err, ErrRelativeNamespaceURI) {
				t.Fatalf("version=%d: Canonicalize(root, excluded sig) = %v, want ErrRelativeNamespaceURI", ver, err)
			}
			if _, err := Canonicalize(opts, nested); !errors.Is(err, ErrRelativeNamespaceURI) {
				t.Fatalf("version=%d: Canonicalize(excluded descendant) = %v, want ErrRelativeNamespaceURI", ver, err)
			}
			rootExcl := Options{Version: ver, Excluded: map[*etree.Element]bool{doc.Root(): true}}
			if _, err := CanonicalizeDocument(rootExcl, doc); !errors.Is(err, ErrRelativeNamespaceURI) {
				t.Fatalf("version=%d: CanonicalizeDocument(excluded root) = %v, want ErrRelativeNamespaceURI", ver, err)
			}
		}
	})

	// 4. Programmatic duplicate xmlns:p on an ancestor uses last-attribute-wins (matching s.element)
	// AND still rejects a shadowed first-attribute relative URI.
	t.Run("programmatic_duplicate_xmlns_on_ancestor", func(t *testing.T) {
		doc := etree.NewDocument()
		root := doc.CreateElement("root")
		root.Attr = []etree.Attr{
			{Space: "xmlns", Key: "p", Value: "http://first.example/ns"},
			{Space: "xmlns", Key: "p", Value: "http://second.example/ns"},
		}
		child := root.CreateElement("p:child")
		gotV10, err := Canonicalize(Options{Version: V10}, child)
		if err != nil {
			t.Fatal(err)
		}
		if string(gotV10) != `<p:child xmlns:p="http://second.example/ns"></p:child>` {
			t.Fatalf("V10 duplicate ancestor xmlns = %s, want http://second.example/ns", gotV10)
		}
		gotExc, err := Canonicalize(Options{Version: Exclusive}, child)
		if err != nil {
			t.Fatal(err)
		}
		if string(gotExc) != `<p:child xmlns:p="http://second.example/ns"></p:child>` {
			t.Fatalf("Exclusive duplicate ancestor xmlns = %s, want http://second.example/ns", gotExc)
		}

		// Now make the first (overridden) xmlns:p relative: both CanonicalizeDocument and Canonicalize must reject.
		root.Attr[0].Value = "relative/first"
		for _, ver := range versions {
			if _, err := CanonicalizeDocument(Options{Version: ver}, doc); !errors.Is(err, ErrRelativeNamespaceURI) {
				t.Fatalf("version=%d: CanonicalizeDocument = %v, want ErrRelativeNamespaceURI", ver, err)
			}
			if _, err := Canonicalize(Options{Version: ver}, child); !errors.Is(err, ErrRelativeNamespaceURI) {
				t.Fatalf("version=%d: Canonicalize(child) = %v, want ErrRelativeNamespaceURI", ver, err)
			}
		}
	})
}

func FuzzC14NFromRawXML(f *testing.F) {
	seeds := []string{
		`<doc xmlns="http://example.com" xmlns:p="urn:x"><p:child a="1&amp;2" b="3">hi</p:child></doc>`,
		"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!--c--><a xmlns=\"http://ns\"><b xmlns=\"\"><c xml:lang=\"en\"/></b></a>",
		"\xEF\xBB\xBF<r xmlns:a=\"https://a.example/1\" xml:base=\"http://h/d/\"><x xml:base=\"sub\" xml:id=\"i1\"/></r>",
		`<root xmlns:x="urn:relative-test"><x:e attr="tab	newline
cr&#xD;"/></root>`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		doc, err := xmltree.Parse(data, xmltree.WithLimits(32, 512))
		if err != nil {
			return
		}
		for _, ver := range []Version{V10, V11, Exclusive} {
			opts := Options{Version: ver, WithComments: true}
			got, errGot := CanonicalizeDocument(opts, doc)
			want, errWant := oracleCanonicalizeDocument(opts, doc)
			if (errGot == nil) != (errWant == nil) {
				t.Fatalf("v=%d error mismatch: got=%v want=%v", ver, errGot, errWant)
			}
			if errGot == nil {
				if !bytes.Equal(got, want) {
					t.Fatalf("v=%d output mismatch:\n got=%s\nwant=%s", ver, got, want)
				}
				doc2, err := xmltree.Parse(got, xmltree.WithLimits(32, 512))
				if err != nil {
					t.Fatalf("v=%d canonical output failed Parse: %v\nout=%s", ver, err, got)
				}
				got2, err := CanonicalizeDocument(opts, doc2)
				if err != nil || !bytes.Equal(got, got2) {
					t.Fatalf("v=%d non-idempotent canonical output", ver)
				}
			}
		}
	})
}
