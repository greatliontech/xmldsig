package xmldsig

import (
	"bytes"
	"strings"
	"testing"

	"github.com/beevik/etree"
)

// TestDocumentSerialization covers Document.Bytes and Document.WriteTo — the consumer-facing
// serialization of a wrapped document — confirming both emit the same octets and round-trip.
func TestDocumentSerialization(t *testing.T) {
	doc := parseDoc(t, `<doc><content>hello</content></doc>`)

	b, err := doc.Bytes()
	if err != nil {
		t.Fatalf("Bytes: %v", err)
	}
	if !strings.Contains(string(b), "<content>hello</content>") {
		t.Errorf("Bytes() = %q, want the document content", b)
	}

	var buf bytes.Buffer
	n, err := doc.WriteTo(&buf)
	if err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	if n != int64(buf.Len()) {
		t.Errorf("WriteTo reported %d bytes, wrote %d", n, buf.Len())
	}
	if !bytes.Equal(b, buf.Bytes()) {
		t.Errorf("Bytes() and WriteTo produced different octets:\n Bytes:   %q\n WriteTo: %q", b, buf.Bytes())
	}

	// The serialized bytes re-parse to the same content.
	if got := parseDoc(t, string(b)).Root().Etree().FindElement("content").Text(); got != "hello" {
		t.Errorf("serialized document did not round-trip: content = %q", got)
	}
}

// TestWrapperNilSafety covers the documented nil contract of the wrapper accessors and the
// wrap/unwrap helpers: a nil *Document / *Element must not panic, and nil maps to nil throughout
// (so a wrapped handle is never a non-nil pointer around a nil node).
func TestWrapperNilSafety(t *testing.T) {
	var d *Document
	var e *Element
	if d.Etree() != nil {
		t.Error("nil Document.Etree() should be nil")
	}
	if d.Root() != nil {
		t.Error("nil Document.Root() should be nil")
	}
	if e.Etree() != nil {
		t.Error("nil Element.Etree() should be nil")
	}
	if e.Tag() != "" {
		t.Errorf("nil Element.Tag() = %q, want empty", e.Tag())
	}
	if e.Text() != "" {
		t.Errorf("nil Element.Text() = %q, want empty", e.Text())
	}
	if FromEtree(nil) != nil {
		t.Error("FromEtree(nil) should be nil")
	}
	if FromEtreeElement(nil) != nil {
		t.Error("FromEtreeElement(nil) should be nil")
	}
	if wrapDoc(nil) != nil || wrapEl(nil) != nil {
		t.Error("wrapDoc(nil)/wrapEl(nil) should be nil")
	}
	if wrapEls(nil) != nil || etreeEls(nil) != nil {
		t.Error("wrapEls(nil)/etreeEls(nil) should be nil")
	}
}

// TestWrapperInteropRoundTrip covers Element.Tag/Text on real nodes and the etree interop seam:
// wrapping an etree node then unwrapping returns the EXACT same node (pointer identity), which the
// verified-node-identity contract (INV-REF-IS-WHAT-APP-READS) relies on.
func TestWrapperInteropRoundTrip(t *testing.T) {
	rawDoc := etree.NewDocument()
	if err := rawDoc.ReadFromString(`<r><child>text!</child></r>`); err != nil {
		t.Fatal(err)
	}
	rawRoot := rawDoc.Root()

	if FromEtree(rawDoc).Etree() != rawDoc {
		t.Error("FromEtree(d).Etree() is not the same *etree.Document")
	}
	if FromEtreeElement(rawRoot).Etree() != rawRoot {
		t.Error("FromEtreeElement(e).Etree() is not the same *etree.Element")
	}
	if got := FromEtree(rawDoc).Root().Etree(); got != rawRoot {
		t.Error("Document.Root().Etree() is not the document root element")
	}
	if got := FromEtreeElement(rawRoot).Tag(); got != "r" {
		t.Errorf("Tag() = %q, want r", got)
	}
	if got := FromEtreeElement(rawRoot.FindElement("child")).Text(); got != "text!" {
		t.Errorf("Text() = %q, want text!", got)
	}
}

// TestWrapElsOrder covers the slice wrap/unwrap helpers preserving order, count, and per-element
// identity (so e.g. FindSignatures and Request.Objects keep their elements in order).
func TestWrapElsOrder(t *testing.T) {
	a, b, c := etree.NewElement("a"), etree.NewElement("b"), etree.NewElement("c")
	in := []*etree.Element{a, b, c}
	wrapped := wrapEls(in)
	if len(wrapped) != 3 {
		t.Fatalf("wrapEls len = %d, want 3", len(wrapped))
	}
	back := etreeEls(wrapped)
	if len(back) != 3 || back[0] != a || back[1] != b || back[2] != c {
		t.Errorf("etreeEls did not round-trip order/identity: got %v, want [a b c]", back)
	}
}
