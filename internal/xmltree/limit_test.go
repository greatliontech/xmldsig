package xmltree

import (
	"errors"
	"strings"
	"testing"
)

// nestedXML returns a document of the given element nesting depth: <a><a>…x…</a></a>.
func nestedXML(depth int) string {
	var sb strings.Builder
	for range depth {
		sb.WriteString("<a>")
	}
	sb.WriteString("x")
	for range depth {
		sb.WriteString("</a>")
	}
	return sb.String()
}

func TestParseDepthLimit(t *testing.T) {
	if _, err := ParseString(nestedXML(20), WithLimits(10, 0)); !errors.Is(err, ErrTraversalLimit) {
		t.Errorf("depth 20 with maxDepth 10: got %v, want ErrTraversalLimit", err)
	}
	if _, err := ParseString(nestedXML(20), WithLimits(50, 0)); err != nil {
		t.Errorf("depth 20 with maxDepth 50: unexpected error %v", err)
	}
}

func TestParseNodeLimit(t *testing.T) {
	var sb strings.Builder
	sb.WriteString("<root>")
	for range 20 {
		sb.WriteString("<a/>")
	}
	sb.WriteString("</root>")
	if _, err := ParseString(sb.String(), WithLimits(0, 5)); !errors.Is(err, ErrTraversalLimit) {
		t.Errorf("21 elements with maxNodes 5: got %v, want ErrTraversalLimit", err)
	}
	if _, err := ParseString(sb.String(), WithLimits(0, 100)); err != nil {
		t.Errorf("21 elements with maxNodes 100: unexpected error %v", err)
	}
}

func TestParseDefaultDepthLimitNoCrash(t *testing.T) {
	// A document deeper than the default bound must return a clean error, not a stack overflow.
	if _, err := ParseString(nestedXML(DefaultMaxDepth + 1000)); !errors.Is(err, ErrTraversalLimit) {
		t.Errorf("over-deep document: got %v, want ErrTraversalLimit", err)
	}
}

func TestParseNormalWithinLimits(t *testing.T) {
	if _, err := ParseString(`<doc><a><b>x</b></a><c/></doc>`); err != nil {
		t.Errorf("a normal document must parse within the default limits: %v", err)
	}
}
