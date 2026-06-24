package xmldsig

import (
	"errors"
	"strings"
	"testing"
)

func TestPublicParseTraversalLimit(t *testing.T) {
	// The depth/node bounds are reachable through the public Parse, so a pathological document is
	// rejected at the parse boundary — before any recursive walk (Verify, c14n, ID resolution) sees it.
	var sb strings.Builder
	for range 6000 {
		sb.WriteString("<a>")
	}
	sb.WriteString("x")
	for range 6000 {
		sb.WriteString("</a>")
	}
	if _, err := ParseString(sb.String()); !errors.Is(err, ErrTraversalLimit) {
		t.Errorf("over-deep document through public Parse: got %v, want ErrTraversalLimit", err)
	}
	// A caller can tighten the bound.
	if _, err := ParseString(`<a><a><a/></a></a>`, WithLimits(2, 0)); !errors.Is(err, ErrTraversalLimit) {
		t.Errorf("WithLimits(2): got %v, want ErrTraversalLimit", err)
	}
	// A normal signed-document-shaped tree is well within the defaults.
	if _, err := ParseString(`<doc><content>x</content></doc>`); err != nil {
		t.Errorf("normal document: %v", err)
	}
}
