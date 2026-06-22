package c14n

import "testing"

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
