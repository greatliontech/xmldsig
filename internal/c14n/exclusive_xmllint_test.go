package c14n

import (
	"os/exec"
	"strings"
	"testing"
)

// TestExclusiveDifferentialVsXmllint cross-checks the exclusive canonicalizer against the
// reference implementation `xmllint --exc-c14n` over a corpus of namespace-tricky documents
// (shadowing, undeclaration, attribute-prefix utilization, redundant redeclaration). It is
// skipped where xmllint is unavailable so the suite stays portable.
func TestExclusiveDifferentialVsXmllint(t *testing.T) {
	xmllint, err := exec.LookPath("xmllint")
	if err != nil {
		t.Skip("xmllint not installed; skipping differential check")
	}
	corpus := []string{
		`<a xmlns:unused="urn:u" xmlns:p="urn:p"><p:b/></a>`,
		`<n0:a xmlns:n0="urn:0" xmlns:n1="urn:1"><n1:b n0:x="1"/></n0:a>`,
		`<a xmlns="urn:d"><b xmlns=""><c/></b></a>`,
		`<doc><e1 xmlns:a="urn:a" a:x="1"><e2 xmlns:a="urn:a"><a:e3/></e2></e1></doc>`,
		`<r xmlns:p="urn:p"><p:e xmlns="urn:d" foo="1">t</p:e></r>`,
		// shadow a prefix to a different value and back, through non-utilizing intermediates.
		`<p:a xmlns:p="urn:1"><n1 xmlns:p="urn:2"><n2 xmlns:p="urn:1"><p:leaf/></n2></n1></p:a>`,
		`<p:a xmlns:p="urn:1"><b xmlns:p="urn:2"><p:c/></b></p:a>`,
		// default-namespace change and undeclaration nested (URIs must be absolute for xmllint).
		`<a xmlns="urn:u1"><b xmlns="urn:u2"><c xmlns=""><d/></c></b></a>`,
		// multiple prefixes, mixed utilization and attribute prefixes.
		`<x:a xmlns:x="urn:x" xmlns:y="urn:y" xmlns:z="urn:z" y:k="v"><x:b><z:c/></x:b></x:a>`,
		// xml: namespace attribute is utilized but never rendered as a declaration.
		`<a xmlns:p="urn:p" xml:lang="en"><p:b xml:space="preserve"/></a>`,
		// text, comments-excluded, entities.
		`<a xmlns:p="urn:p"><p:b>x &amp; y &lt; z</p:b></a>`,
	}
	for _, src := range corpus {
		cmd := exec.Command(xmllint, "--exc-c14n", "-")
		cmd.Stdin = strings.NewReader(src)
		want, err := cmd.Output()
		if err != nil {
			t.Fatalf("xmllint on %q: %v", src, err)
		}
		doc := parse(t, src)
		got, err := Canonicalize(Options{Version: Exclusive}, doc.Root())
		if err != nil {
			t.Fatalf("canonicalize %q: %v", src, err)
		}
		if string(got) != string(want) {
			t.Errorf("diverged on %q:\n got  %q\n want %q", src, got, want)
		}
	}
}
