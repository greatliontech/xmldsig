package xmltree

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"pgregory.net/rapid"
)

func TestPropertyParseLineEndingAndBOMInvariance(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		// Build a valid XML document with \n line breaks across text, comments, PIs, and attributes,
		// then randomly replace \n with \r\n or \r and optionally prepend a single UTF-8 BOM.
		textLines := rapid.SliceOfN(rapid.SampledFrom([]string{"alpha", "beta", "delta", "gamma"}), 1, 4).Draw(t, "textLines")
		attrParts := rapid.SliceOfN(rapid.SampledFrom([]string{"one", "two", "three"}), 1, 4).Draw(t, "attrParts")
		commentLines := rapid.SliceOfN(rapid.SampledFrom([]string{"c1", "c2"}), 1, 3).Draw(t, "commentLines")

		canonicalSrc := fmt.Sprintf(
			"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!--%s-->\n<root a=\"%s\" charref=\"a&#x9;b&#xA;c&#xD;d\">%s<?pi x\ny?></root>",
			strings.Join(commentLines, "\n"),
			strings.Join(attrParts, "\n"),
			strings.Join(textLines, "\n"),
		)

		var variant strings.Builder
		if rapid.Bool().Draw(t, "prependBOM") {
			variant.WriteString("\xEF\xBB\xBF")
		}
		for i := 0; i < len(canonicalSrc); i++ {
			if canonicalSrc[i] == '\n' {
				switch rapid.IntRange(0, 2).Draw(t, fmt.Sprintf("nl_%d", i)) {
				case 0:
					variant.WriteString("\n")
				case 1:
					variant.WriteString("\r\n")
				case 2:
					variant.WriteString("\r")
				}
			} else {
				variant.WriteByte(canonicalSrc[i])
			}
		}

		docBase, err := ParseString(canonicalSrc)
		if err != nil {
			t.Fatalf("canonicalSrc Parse failed: %v", err)
		}
		docVar, err := ParseString(variant.String())
		if err != nil {
			t.Fatalf("variant Parse failed: %v\nvariant=%q", err, variant.String())
		}

		// Attribute literal line breaks must normalize to single spaces, while character references
		// (&#x9;, &#xA;, &#xD;) MUST preserve exact control characters!
		wantAttrA := strings.Join(attrParts, " ")
		if gotA := docVar.Root().SelectAttrValue("a", ""); gotA != wantAttrA {
			t.Fatalf("attr a = %q, want %q", gotA, wantAttrA)
		}
		if gotRef := docVar.Root().SelectAttrValue("charref", ""); gotRef != "a\tb\nc\rd" {
			t.Fatalf("attr charref = %q, want %q", gotRef, "a\tb\nc\rd")
		}
		if docVar.Root().Text() != docBase.Root().Text() {
			t.Fatalf("text EOL normalization mismatch: got %q, want %q", docVar.Root().Text(), docBase.Root().Text())
		}
	})
}

func TestPropertyDuplicateAttributeAlwaysRejected(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		uri := rapid.SampledFrom([]string{
			"http://example.com/ns",
			"https://example.org/schema",
			"urn:oasis:names:tc:test",
		}).Draw(t, "nsURI")
		local := rapid.SampledFrom([]string{"id", "amount", "code", "type"}).Draw(t, "local")
		v1 := rapid.SampledFrom([]string{"1", "admin", "safe"}).Draw(t, "v1")
		v2 := rapid.SampledFrom([]string{"1", "user", "evil"}).Draw(t, "v2")

		var src string
		switch rapid.IntRange(0, 2).Draw(t, "dupKind") {
		case 0:
			// Duplicate unprefixed QName.
			src = fmt.Sprintf(`<root %s=%q %s=%q/>`, local, v1, local, v2)
		case 1:
			// Duplicate expanded {namespaceURI, localName} across two distinct prefixes bound to the same URI.
			src = fmt.Sprintf(`<root xmlns:p1=%q xmlns:p2=%q p1:%s=%q p2:%s=%q/>`, uri, uri, local, v1, local, v2)
		case 2:
			// Duplicate xmlns:prefix declaration on the same element.
			src = fmt.Sprintf(`<root xmlns:p1=%q xmlns:p1=%q/>`, uri, uri+"/other")
		}

		_, err := ParseString(src)
		if !errors.Is(err, ErrDuplicateAttribute) {
			t.Fatalf("ParseString(%s) = %v, want ErrDuplicateAttribute", src, err)
		}
	})
}

func TestPropertyTraversalLimitsExactBoundaries(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		depth := rapid.IntRange(1, 10).Draw(t, "depth")
		extraSiblings := rapid.IntRange(0, 8).Draw(t, "extraSiblings")
		totalNodes := depth + extraSiblings

		var sb strings.Builder
		for i := 0; i < depth; i++ {
			sb.WriteString("<e>")
		}
		for i := 0; i < extraSiblings; i++ {
			sb.WriteString("<s/>")
		}
		for i := 0; i < depth; i++ {
			sb.WriteString("</e>")
		}
		src := sb.String()

		// Note: extraSiblings sit inside the innermost <e>, so if extraSiblings > 0 the maximum
		// nesting depth is depth + 1; otherwise it is depth.
		actualDepth := depth
		if extraSiblings > 0 {
			actualDepth = depth + 1
		}

		if _, err := ParseString(src, WithLimits(actualDepth, totalNodes)); err != nil {
			t.Fatalf("exact boundary WithLimits(%d, %d) failed: %v", actualDepth, totalNodes, err)
		}
		if actualDepth > 1 {
			if _, err := ParseString(src, WithLimits(actualDepth-1, totalNodes)); !errors.Is(err, ErrTraversalLimit) {
				t.Fatalf("depth-1 WithLimits(%d, %d) = %v, want ErrTraversalLimit", actualDepth-1, totalNodes, err)
			}
		}
		if totalNodes > 1 {
			if _, err := ParseString(src, WithLimits(actualDepth, totalNodes-1)); !errors.Is(err, ErrTraversalLimit) {
				t.Fatalf("nodes-1 WithLimits(%d, %d) = %v, want ErrTraversalLimit", actualDepth, totalNodes-1, err)
			}
		}
	})
}

func FuzzParse(f *testing.F) {
	for _, seed := range []string{
		`<doc xmlns="http://example.com"><item Id="i1">hello</item></doc>`,
		"\xEF\xBB\xBF<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc a=\"1\t2\r\n3\"/>",
		"\xEF\xBB\xBF\xEF\xBB\xBF<doc/>",
		"<!DOCTYPE doc [<!ENTITY x \"y\">]><doc/>",
		`<doc xmlns:p1="urn:a" xmlns:p2="urn:a" p1:k="1" p2:k="2"/>`,
		`<doc xmlns:xml="urn:wrong"/>`,
		`<doc xmlns:p=""/>`,
		"<a/><b/>",
		"outside<a/>",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		doc, err := Parse(data, WithLimits(32, 1024))
		if !utf8.Valid(data) && err == nil {
			t.Fatalf("Parse accepted invalid UTF-8: %x", data)
		}
		if err != nil {
			return
		}
		if doc == nil || doc.Root() == nil {
			t.Fatal("Parse succeeded with nil document or nil root")
		}
		if err := CheckTraversalLimits(doc, 32, 1024); err != nil {
			t.Fatalf("CheckTraversalLimits failed on freshly parsed document: %v", err)
		}
	})
}
