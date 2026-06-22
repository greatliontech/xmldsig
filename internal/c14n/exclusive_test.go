package c14n

import "testing"

// Golden outputs verified against `xmllint --exc-c14n`.
func TestExclusiveWholeDocument(t *testing.T) {
	cases := []struct{ in, want string }{
		{
			// Unused namespace declarations are dropped; a used prefix is rendered at the
			// element that visibly utilizes it.
			in:   `<a xmlns:unused="urn:u" xmlns:p="urn:p"><p:b/></a>`,
			want: `<a><p:b xmlns:p="urn:p"></p:b></a>`,
		},
		{
			// An attribute's prefix is a visible utilization; n0 is used by <a> and the
			// n0:x attribute, n1 only by <b>.
			in:   `<n0:a xmlns:n0="urn:0" xmlns:n1="urn:1"><n1:b n0:x="1"/></n0:a>`,
			want: `<n0:a xmlns:n0="urn:0"><n1:b xmlns:n1="urn:1" n0:x="1"></n1:b></n0:a>`,
		},
		{
			// Default-namespace declaration and its xmlns="" undeclaration are preserved.
			in:   `<a xmlns="urn:d"><b xmlns=""><c/></b></a>`,
			want: `<a xmlns="urn:d"><b xmlns=""><c></c></b></a>`,
		},
		{
			// A redundant redeclaration on an element that does not itself use the prefix is
			// dropped (e2), while the deeper use (a:e3) is already covered by e1's render.
			in:   `<doc><e1 xmlns:a="urn:a" a:x="1"><e2 xmlns:a="urn:a"><a:e3/></e2></e1></doc>`,
			want: `<doc><e1 xmlns:a="urn:a" a:x="1"><e2><a:e3></a:e3></e2></e1></doc>`,
		},
		{
			// An UNPREFIXED attribute is in no namespace and does NOT visibly utilize the
			// default namespace, so the element's own xmlns="urn:d" is dropped (p:e only
			// utilizes p; foo is unprefixed).
			in:   `<r xmlns:p="urn:p"><p:e xmlns="urn:d" foo="1">t</p:e></r>`,
			want: `<r><p:e xmlns:p="urn:p" foo="1">t</p:e></r>`,
		},
	}
	for _, tc := range cases {
		doc := parse(t, tc.in)
		got, err := Canonicalize(Options{Version: Exclusive}, doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != tc.want {
			t.Errorf("in %q:\n got  %q\n want %q", tc.in, got, tc.want)
		}
	}
}

// TestExclusiveRelocationStability is the defining property of exclusive c14n
// (INV-C14N-NS-MINIMAL): a signed fragment's canonical form is independent of the ancestor
// XML context, as long as the prefixes it visibly utilizes are bound to the same values.
func TestExclusiveRelocationStability(t *testing.T) {
	contexts := []string{
		`<root xmlns:p="urn:p"><p:b>x</p:b></root>`,
		`<other xmlns:p="urn:p" xmlns:q="urn:q" q:attr="1"><p:b>x</p:b></other>`,
		`<deep xmlns:p="urn:p"><mid xmlns:z="urn:z"><p:b>x</p:b></mid></deep>`,
	}
	const want = `<p:b xmlns:p="urn:p">x</p:b>`
	for _, ctx := range contexts {
		doc := parse(t, ctx)
		// locate the p:b element (deepest).
		el := doc.Root()
		for len(el.ChildElements()) > 0 {
			el = el.ChildElements()[0]
		}
		got, err := Canonicalize(Options{Version: Exclusive}, el)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("context %q:\n got  %q\n want %q", ctx, got, want)
		}
	}
}

func TestExclusiveInclusiveNamespacesPrefixList(t *testing.T) {
	// <a> visibly utilizes nothing; with PrefixList ["c"], the in-scope c namespace is
	// rendered onto the apex anyway (inclusive treatment), but p is not.
	doc := parse(t, `<root xmlns:p="urn:p" xmlns:c="urn:c"><a>x</a></root>`)
	a := doc.Root().ChildElements()[0]

	got, err := Canonicalize(Options{Version: Exclusive}, a)
	if err != nil {
		t.Fatal(err)
	}
	if want := `<a>x</a>`; string(got) != want {
		t.Errorf("no PrefixList:\n got %q\nwant %q", got, want)
	}

	got, err = Canonicalize(Options{Version: Exclusive, InclusivePrefixes: []string{"c"}}, a)
	if err != nil {
		t.Fatal(err)
	}
	if want := `<a xmlns:c="urn:c">x</a>`; string(got) != want {
		t.Errorf("PrefixList [c]:\n got %q\nwant %q", got, want)
	}
}

func TestExclusiveDefaultPrefixToken(t *testing.T) {
	// <p:a> utilizes prefix p but not the default namespace; #default in the PrefixList
	// forces the in-scope default to be rendered too.
	doc := parse(t, `<root xmlns="urn:d" xmlns:p="urn:p"><p:a>x</p:a></root>`)
	a := doc.Root().ChildElements()[0]

	got, err := Canonicalize(Options{Version: Exclusive}, a)
	if err != nil {
		t.Fatal(err)
	}
	if want := `<p:a xmlns:p="urn:p">x</p:a>`; string(got) != want {
		t.Errorf("no #default:\n got %q\nwant %q", got, want)
	}

	got, err = Canonicalize(Options{Version: Exclusive, InclusivePrefixes: []string{"#default"}}, a)
	if err != nil {
		t.Fatal(err)
	}
	if want := `<p:a xmlns="urn:d" xmlns:p="urn:p">x</p:a>`; string(got) != want {
		t.Errorf("#default:\n got %q\nwant %q", got, want)
	}
}

func TestExclusiveNoXMLAttributeInheritance(t *testing.T) {
	// Exclusive c14n does NOT inherit xml:* onto the apex (the inverse of inclusive).
	doc := parse(t, `<a xml:lang="en" xml:base="urn:x"><d>x</d></a>`)
	d := doc.Root().ChildElements()[0]
	got, err := Canonicalize(Options{Version: Exclusive}, d)
	if err != nil {
		t.Fatal(err)
	}
	if want := `<d>x</d>`; string(got) != want {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
	// Inclusive (V10) DOES inherit, confirming the contrast.
	inc, _ := Canonicalize(Options{Version: V10}, d)
	if want := `<d xml:base="urn:x" xml:lang="en">x</d>`; string(inc) != want {
		t.Errorf("inclusive contrast:\n got %q\nwant %q", inc, want)
	}
}

func TestExclusiveWithComments(t *testing.T) {
	doc := parse(t, `<a xmlns:p="urn:p"><p:b><!--c-->x</p:b></a>`)
	b := doc.Root().ChildElements()[0]
	got, err := Canonicalize(Options{Version: Exclusive, WithComments: true}, b)
	if err != nil {
		t.Fatal(err)
	}
	if want := `<p:b xmlns:p="urn:p"><!--c-->x</p:b>`; string(got) != want {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
}
