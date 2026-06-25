package c14n

import "testing"

// TestXMLBaseFixupApexModel exercises the xml:base fix-up END TO END through Canonicalize (the
// fragment apex model: the apex's ancestors are all omitted from the node-set), i.e. the real
// apexXMLFixup → ancestorXMLBases → joinXMLBase path, which TestJoinXMLBaseSpecExample (a direct
// joinXMLBase call) does not. Expected values were confirmed against libxml2 (xmlC14NDocDumpMemory,
// C14N 1.1, descendant-or-self node-set).
func TestXMLBaseFixupApexModel(t *testing.T) {
	cases := []struct{ name, src, want string }{
		// C14N 1.1 §2.4 example structure under the FULL-omission apex model (a, b, c all omitted):
		// the contiguously-omitted bases foo/bar, .., .. plus the apex d's own x reduce to ../x.
		{"relative-chain", `<a xml:base="foo/bar"><b xml:base=".."><c xml:base=".."><d xml:base="x"/></c></b></a>`, "../x"},
		// Absolute outermost base (the realistic XAdES case): the scheme+authority prefix is preserved.
		{"absolute-chain", `<a xml:base="http://h/a/b/c/q"><b xml:base=".."><c xml:base=".."><d xml:base="x"/></c></b></a>`, "http://h/a/x"},
	}
	for _, tc := range cases {
		doc := parse(t, tc.src)
		apex := doc.FindElement("//d")
		if apex == nil {
			t.Fatalf("%s: apex //d not found", tc.name)
		}
		out, err := Canonicalize(Options{Version: V11}, apex)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		want := `<d xml:base="` + tc.want + `"></d>`
		if string(out) != want {
			t.Errorf("%s: got %s, want %s", tc.name, out, want)
		}
	}
}

func TestJoinURIReference(t *testing.T) {
	// The combination examples stated in Canonical XML 1.1 §2.4.
	cases := []struct{ base, ref, want string }{
		{"abc/", "../", ""},
		{"../", "../", "../../"},
		{"..", "..", "../../"},
		{"foo/bar", "x", "foo/x"},
		{"../../", "x", "../../x"},
		{"foo/bar", "..", ""},
		{"a/b/c", "../d", "a/d"},
		{"", "x", "x"},
		{"http://example.com/a/b", "../c", "http://example.com/c"}, // absolute base
		{"http://x/y", "z", "http://x/z"},
		// C14N 1.1 §2.4 modifications applied to an ABSOLUTE base's path (where unmodified
		// RFC 3986 diverges): repeated "/" collapse, and a trailing ".." is a directory.
		{"http://h/a//b/c", "x", "http://h/a/b/x"},
		{"http://h/a/..", "x", "http://h/x"},
		{"http://h", "x", "http://h/x"}, // authority, empty path
		{"a//b/c", "x", "a/b/x"},        // relative, repeated "/" collapse
	}
	for _, tc := range cases {
		if got := joinURIReference(tc.base, tc.ref); got != tc.want {
			t.Errorf("join(%q, %q) = %q, want %q", tc.base, tc.ref, got, tc.want)
		}
	}
}

func TestJoinXMLBaseSpecExample(t *testing.T) {
	// C14N 1.1 §2.4: with b and c removed from
	//   <a xml:base="foo/bar"><b xml:base=".."><c xml:base=".."><d xml:base="x">
	// the fixed-up xml:base on d is "../../x". The join values are the omitted ancestors'
	// bases (b, c) in document order, then d's own.
	got := joinXMLBase([]string{"..", "..", "x"})
	if want := "../../x"; got != want {
		t.Errorf("joinXMLBase = %q, want %q", got, want)
	}
}
