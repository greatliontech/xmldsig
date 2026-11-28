package xmldsig

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/greatliontech/xmldsig/internal/xmltree"
)

// TestC14NDifferentialVsXmllint validates the FULL public pipeline — xmltree.Parse (attribute
// normalization) followed by the inclusive canonicalizers — against the reference
// `xmllint --c14n` (Canonical XML 1.0) and `--c14n11` (1.1). The corpus is DTD-free but
// reproduces the behaviors the W3C C14N 1.0 §3.3/§3.4 examples demonstrate: namespace/
// attribute axis ordering, superfluous-namespace elimination, xmlns="" undeclaration,
// character-reference handling, CDATA replacement, text/attribute escaping, and attribute-
// value normalization. (The §3.3/§3.4 examples themselves rely on DTD ATTLIST defaults/types
// that encoding/xml does not process — see AllowDTD and docs/specs/security.md §5.)
func TestC14NDifferentialVsXmllint(t *testing.T) {
	xmllint, err := exec.LookPath("xmllint")
	if err != nil {
		t.Skip("xmllint not installed; skipping differential check")
	}

	corpus := []string{
		// §3.3 e5: namespace axis before attribute axis; namespaces sorted by prefix;
		// attributes sorted by (namespace URI, local) — b:attr before a:attr (URI is the
		// primary key), and attr2 before the namespaced attrs (unqualified attr => empty URI).
		`<doc><e5 a:attr="out" b:attr="sorted" attr2="all" attr="x"` +
			` xmlns:b="http://www.ietf.org" xmlns:a="http://www.w3.org" xmlns="http://example.org"/></doc>`,
		// §3.3 e6-e9: superfluous-namespace elimination and xmlns="" undeclaration nesting.
		`<doc><e6 xmlns="" xmlns:a="http://www.w3.org"><e7 xmlns="http://www.ietf.org">` +
			`<e8 xmlns="" xmlns:a="http://www.w3.org"><e9 xmlns="" xmlns:a="http://www.ietf.org"/></e8></e7></e6></doc>`,
		// §3.3 empty elements + whitespace inside start tags.
		"<doc>\n   <e1   />\n   <e2   ></e2>\n   <e3   name = \"elem3\"   id=\"elem3\"   />\n</doc>",
		// §3.4 text: a CR character reference survives (escaped &#xD;) while a literal newline
		// reference becomes a literal newline.
		"<doc><text>First line&#x0d;&#10;Second line</text></doc>",
		// §3.4 character reference replacement.
		`<doc><value>&#x32;</value></doc>`,
		// §3.4 CDATA replacement + text escaping of > & <.
		`<doc><compute><![CDATA[value>"0" && value<"10" ?"valid":"error"]]></compute></doc>`,
		// §3.4 attribute escaping (" -> &quot;, & -> &amp;, < -> &lt;; > NOT escaped in attrs).
		`<doc><compute expr='value>"0" &amp;&amp; value&lt;"10" ?"valid":"error"'>valid</compute></doc>`,
		// §3.4 attribute-value normalization: literal whitespace -> single space, whitespace
		// character references preserved and escaped.
		"<doc><norm attr=' &apos;   &#x20;&#13;&#xa;&#9;   &apos; '/></doc>",
	}

	run := func(flag, src string) string {
		cmd := exec.Command(xmllint, flag, "-")
		cmd.Stdin = strings.NewReader(src)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("xmllint %s on %q: %v", flag, src, err)
		}
		return string(out)
	}

	for _, tc := range []struct {
		flag string
		id   AlgorithmID
	}{
		{"--c14n", AlgC14N10},
		{"--c14n11", AlgC14N11},
	} {
		c, err := NewCanonicalizer(tc.id)
		if err != nil {
			t.Fatal(err)
		}
		for _, src := range corpus {
			doc, err := xmltree.ParseString(src)
			if err != nil {
				t.Fatalf("parse %q: %v", src, err)
			}
			got, err := c.Canonicalize(wrapEl(doc.Root()))
			if err != nil {
				t.Fatal(err)
			}
			if want := run(tc.flag, src); string(got) != want {
				t.Errorf("%s diverged on %q:\n got  %q\n want %q", tc.id, src, got, want)
			}
		}
	}
}
