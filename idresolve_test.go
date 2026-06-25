package xmldsig

import (
	"strings"
	"testing"
)

func TestResolveID(t *testing.T) {
	doc := mustParse(t, `<root>
	  <a Id="one">A</a>
	  <b xml:id="two">B</b>
	  <c ref="three">C</c>
	</root>`)
	root := doc.Etree().Root()

	if el, err := resolveID(root, "one", nil); err != nil || el == nil || el.Tag != "a" {
		t.Errorf("resolve one: el=%v err=%v", el, err)
	}
	if el, err := resolveID(root, "two", nil); err != nil || el == nil || el.Tag != "b" {
		t.Errorf("resolve xml:id two: el=%v err=%v", el, err)
	}
	// Arbitrary attributes (here "ref") are NOT ID attributes.
	if el, err := resolveID(root, "three", nil); err != nil || el != nil {
		t.Errorf("resolve three (non-ID attr): el=%v err=%v, want nil,nil", el, err)
	}
	// Missing id resolves to nothing, not an error.
	if el, err := resolveID(root, "absent", nil); err != nil || el != nil {
		t.Errorf("resolve absent: el=%v err=%v, want nil,nil", el, err)
	}
}

func TestResolveIDDuplicateIsHardError(t *testing.T) {
	// Two elements sharing an Id is a signature-wrapping vector and must fail closed
	// (INV-DUP-ID-REJECTED).
	doc := mustParse(t, `<root><signed Id="dup">real</signed><evil Id="dup">injected</evil></root>`)
	_, err := resolveID(etreeEl(doc.Root()), "dup", nil)
	if err == nil {
		t.Fatal("expected error for duplicate id")
	}
	if !strings.Contains(err.Error(), "multiple") {
		t.Errorf("error = %v, want it to mention multiple matches", err)
	}
	// A duplicate across the Id / xml:id attribute kinds also collides.
	doc2 := mustParse(t, `<root><a Id="dup"/><b xml:id="dup"/></root>`)
	if _, err := resolveID(etreeEl(doc2.Root()), "dup", nil); err == nil {
		t.Error("expected error for Id/xml:id duplicate")
	}
}

func TestResolveIDCustomAttrs(t *testing.T) {
	// A caller may register additional ID attribute names (e.g. SAML's "ID").
	doc := mustParse(t, `<Assertion ID="a1"/>`)
	attrs := []IDAttr{{"", "ID"}}
	if el, err := resolveID(etreeEl(doc.Root()), "a1", attrs); err != nil || el == nil {
		t.Errorf("custom ID attr: el=%v err=%v", el, err)
	}
	// Without registering it, "ID" is not recognized.
	if el, _ := resolveID(etreeEl(doc.Root()), "a1", nil); el != nil {
		t.Error("default attrs should not match uppercase ID")
	}
}
