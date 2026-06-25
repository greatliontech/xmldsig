package xmldsig

import (
	"errors"
	"testing"
)

// TestApplyTransformFailClosedAndBase64 exercises applyTransform's dispatch directly: the SECURITY-
// critical fail-closed behaviour (any transform this library does not run is refused, never silently
// skipped), the base64 transform on both octet and node-set inputs, and the pipeline-shape guards.
func TestApplyTransformFailClosedAndBase64(t *testing.T) {
	doc := parseDoc(t, `<r><a>aGVsbG8=</a></r>`) // text is base64("hello")
	ns := nodeData(&nodeSet{doc: etreeDoc(doc), apex: etreeDoc(doc).Root()})

	// Fail-closed: XSLT, XPath, XPath Filter 2.0, and ANY unknown algorithm are refused.
	for _, alg := range []AlgorithmID{AlgXSLT, AlgXPath, AlgXPathFilter2, AlgorithmID("urn:totally-bogus-transform")} {
		if _, err := applyTransform(ns, Transform{Algorithm: alg}); !errors.Is(err, ErrUnsupportedTransform) {
			t.Errorf("transform %q: err = %v, want ErrUnsupportedTransform (must fail closed, never skip)", alg, err)
		}
	}

	// base64 transform on octets: valid decodes, invalid errors.
	if out, err := applyTransform(octetData([]byte("aGVsbG8=")), Transform{Algorithm: AlgBase64}); err != nil || string(out.octets) != "hello" {
		t.Errorf("base64 on valid octets: out=%v err=%v, want \"hello\"", out, err)
	}
	if _, err := applyTransform(octetData([]byte("@@not base64@@")), Transform{Algorithm: AlgBase64}); err == nil {
		t.Error("base64 on invalid octets must error")
	}
	// base64 on a node-set decodes its string-value (the <a> text).
	if out, err := applyTransform(ns, Transform{Algorithm: AlgBase64}); err != nil || string(out.octets) != "hello" {
		t.Errorf("base64 on node-set: out=%v err=%v, want \"hello\"", out, err)
	}

	// Pipeline-shape guards: enveloped-signature requires a node-set; c14n on an octet stream is unsupported.
	if _, err := applyTransform(octetData([]byte("x")), Transform{Algorithm: AlgEnvelopedSignature}); err == nil {
		t.Error("enveloped-signature transform on octets must error (needs a node-set)")
	}
	if _, err := applyTransform(octetData([]byte("x")), Transform{Algorithm: AlgExcC14N}); err == nil {
		t.Error("canonicalization transform on octets must error")
	}
}
