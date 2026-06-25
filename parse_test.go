package xmldsig

import (
	"bytes"
	"testing"
)

func TestParseNormalizesLineEndingsInComments(t *testing.T) {
	// XML 1.0 §2.11: a #xD / CRLF inside a comment (or PI) normalizes to a single #xA before
	// parsing, so a signed subtree carrying a CRLF comment canonicalizes IDENTICALLY to its LF
	// form. encoding/xml does not do this for comments/PIs, so without Parse's preprocessing a
	// Windows-authored document would canonicalize with a raw #xD and break interop.
	c, err := NewCanonicalizer(AlgExcC14NWithComments)
	if err != nil {
		t.Fatal(err)
	}
	canon := func(src string) []byte {
		t.Helper()
		doc, err := ParseString(src)
		if err != nil {
			t.Fatal(err)
		}
		out, err := c.Canonicalize(etreeEl(doc.Root()))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, tc := range []struct{ name, crlf, lf string }{
		{"comment", "<doc><!--a\r\nb\rc--><x>t</x></doc>", "<doc><!--a\nb\nc--><x>t</x></doc>"},
		{"pi", "<doc><?p a\r\nb?><x>t</x></doc>", "<doc><?p a\nb?><x>t</x></doc>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			crlf, lf := canon(tc.crlf), canon(tc.lf)
			if !bytes.Equal(crlf, lf) {
				t.Errorf("CRLF and LF forms canonicalized differently:\n crlf %q\n lf   %q", crlf, lf)
			}
			if bytes.IndexByte(crlf, '\r') >= 0 {
				t.Errorf("canonical output retains a raw CR: %q", crlf)
			}
		})
	}
}

func TestParseRejectsDTDByDefault(t *testing.T) {
	if _, err := ParseString(`<!DOCTYPE d><d/>`); err == nil {
		t.Error("Parse must reject a DOCTYPE by default")
	}
	if _, err := ParseString(`<!DOCTYPE d><d/>`, AllowDTD()); err != nil {
		t.Errorf("AllowDTD should permit a DOCTYPE: %v", err)
	}
}
