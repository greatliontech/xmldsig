package c14n

import "testing"

// fragmentChild canonicalizes the first child element of the root as a fragment apex (its
// ancestors are out of the node-set), which is what XML-DSig does for an #id reference.
func canonFragment(t *testing.T, opts Options, src string) string {
	t.Helper()
	doc := parse(t, src)
	got, err := Canonicalize(opts, doc.Root().ChildElements()[0])
	if err != nil {
		t.Fatal(err)
	}
	return string(got)
}

func TestC14N11WholeDocumentMatchesV10(t *testing.T) {
	// For a document with no xml:* inheritance to resolve, C14N 1.1 output is identical to
	// C14N 1.0 (the §3.1 vector).
	doc := parse(t, w3c31Input)
	v10, err := CanonicalizeDocument(Options{Version: V10}, doc)
	if err != nil {
		t.Fatal(err)
	}
	v11, err := CanonicalizeDocument(Options{Version: V11}, doc)
	if err != nil {
		t.Fatal(err)
	}
	if string(v10) != string(v11) {
		t.Errorf("v11 != v10:\n v11 %q\n v10 %q", v11, v10)
	}
}

func TestC14N11InheritsLangAndSpace(t *testing.T) {
	const src = `<a xml:lang="en" xml:space="preserve"><d>txt</d></a>`
	got := canonFragment(t, Options{Version: V11}, src)
	const want = `<d xml:lang="en" xml:space="preserve">txt</d>`
	if got != want {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
}

func TestC14N11DoesNotInheritXMLIDButV10Does(t *testing.T) {
	const src = `<a xml:id="A1"><d>txt</d></a>`
	if got := canonFragment(t, Options{Version: V11}, src); got != `<d>txt</d>` {
		t.Errorf("V11 should not inherit xml:id, got %q", got)
	}
	if got := canonFragment(t, Options{Version: V10}, src); got != `<d xml:id="A1">txt</d>` {
		t.Errorf("V10 should inherit xml:id, got %q", got)
	}
}

func TestC14N11OtherXMLAttrsNotInheritedButV10Inherits(t *testing.T) {
	// Only xml:lang/xml:space/xml:base get special V11 handling; any other xml:* attribute
	// is ordinary and is NOT inherited in V11, whereas V10 simple-inherits all xml:*.
	const src = `<a xml:foo="bar"><d>txt</d></a>`
	if got := canonFragment(t, Options{Version: V11}, src); got != `<d>txt</d>` {
		t.Errorf("V11 should not inherit xml:foo, got %q", got)
	}
	if got := canonFragment(t, Options{Version: V10}, src); got != `<d xml:foo="bar">txt</d>` {
		t.Errorf("V10 should inherit xml:foo, got %q", got)
	}
}

func TestC14N11ApexKeepsOwnLang(t *testing.T) {
	// The apex's own xml:lang wins over the ancestor's (simple redeclaration).
	const src = `<a xml:lang="en"><d xml:lang="fr">txt</d></a>`
	got := canonFragment(t, Options{Version: V11}, src)
	if want := `<d xml:lang="fr">txt</d>`; got != want {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
}

func TestC14N11XMLBaseJoin(t *testing.T) {
	cases := []struct {
		name, src, want string
	}{
		{
			// Absolute ancestor base + relative apex base resolve by RFC 3986.
			name: "absolute ancestor base",
			src:  `<a xml:base="http://example.com/dir/"><d xml:base="file">txt</d></a>`,
			want: `<d xml:base="http://example.com/dir/file">txt</d>`,
		},
		{
			// Relative join that cancels to empty: xml:base MUST NOT be rendered.
			name: "join cancels to empty, base dropped",
			src:  `<a xml:base="x/"><d xml:base="..">txt</d></a>`,
			want: `<d>txt</d>`,
		},
		{
			// An apex with xml:base="" resolves to the ancestor base (empty ref against base).
			name: "empty apex base resolves to ancestor",
			src:  `<a xml:base="http://x/dir/"><d xml:base="">txt</d></a>`,
			want: `<d xml:base="http://x/dir/">txt</d>`,
		},
		{
			// Chained relative ancestors fold into the apex (full-subtree: all omitted).
			name: "chained relative bases",
			src:  `<a xml:base=".."><b xml:base=".."><d xml:base="x">txt</d></b></a>`,
			want: `<d xml:base="../../x">txt</d>`,
		},
		{
			// Distinct ancestor bases — the join must combine them in document order
			// (outermost first), so p/ then q/ then r => p/q/r, never q/p/r.
			name: "distinct relative bases preserve document order",
			src:  `<a xml:base="p/"><b xml:base="q/"><d xml:base="r">txt</d></b></a>`,
			want: `<d xml:base="p/q/r">txt</d>`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := parse(t, tc.src)
			// Navigate to <d>: deepest-first child chain.
			el := doc.Root()
			for len(el.ChildElements()) > 0 {
				el = el.ChildElements()[0]
			}
			got, err := Canonicalize(Options{Version: V11}, el)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Errorf("\n got %q\nwant %q", got, tc.want)
			}
		})
	}
}
