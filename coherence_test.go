package xmldsig

import (
	"crypto/x509"
	"testing"
	"time"
)

func TestTimestampCoherence(t *testing.T) {
	// §5.5.4 step 4)e: a SignatureTimeStamp must be posterior to a content (data-object) timestamp.
	const tContent = 1700000000
	mk := func(t *testing.T, sigTSAt int64) *ValidationReport {
		ca, caKey := testCA(t)
		leaf, leafKey := testLeaf(t, ca, caKey)
		tsa := newTestTSA(t)
		tsa.now = time.Unix(tContent, 0) // the signed content timestamp is created at sign time
		signer := &Signer{
			Key: leafKey, Certs: []*x509.Certificate{leaf}, TSA: tsa,
			XAdES: &XAdESProperties{SigningTime: time.Unix(tContent-100000, 0), DataObjectTimeStamps: []DataObjectTimeStamp{{}}},
		}
		doc := parseDoc(t, `<root><data Id="d1">payload</data></root>`)
		sigEl, err := signer.SignDetached(doc, RefSpec{URI: "#d1", Id: "ref1"})
		if err != nil {
			t.Fatal(err)
		}
		tsa.now = time.Unix(sigTSAt, 0)
		if err := Extend(doc, sigEl, LevelT, ExtendOptions{TSA: tsa}); err != nil {
			t.Fatal(err)
		}
		v := &Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots, Now: func() time.Time { return time.Unix(tContent+1000000, 0) }}
		return v.Validate(doc, sigEl, ProcessWithTime)
	}

	// SignatureTimeStamp BEFORE the content timestamp → incoherent.
	if rep := mk(t, tContent-10000); rep.Indication != Indeterminate || rep.SubIndication != TimestampOrderFailure {
		t.Errorf("incoherent: got %s/%s, want INDETERMINATE/TIMESTAMP_ORDER_FAILURE", rep.Indication, rep.SubIndication)
	}
	// SignatureTimeStamp AFTER the content timestamp → coherent.
	if rep := mk(t, tContent+10000); rep.Indication != Passed {
		t.Errorf("coherent: got %s/%s, want TOTAL-PASSED (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}
