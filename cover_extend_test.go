package xmldsig

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"testing"
)

// extcovCtxTSA is a TSAClient that fails unless the context it is handed carries a sentinel value.
// It pins extendConfig.ctx(): when the caller supplies a non-nil Context, ExtendT must thread *that*
// context (not context.Background()) down to TSAClient.Timestamp.
type extcovCtxTSA struct {
	inner TSAClient
	key   extcovCtxKey
	saw   bool // set when Timestamp observed the sentinel value
}

type extcovCtxKey struct{}

func (t *extcovCtxTSA) Timestamp(ctx context.Context, input []byte, hash crypto.Hash) ([]byte, error) {
	if ctx == nil {
		return nil, errors.New("nil context")
	}
	if ctx.Value(t.key) != "carried" {
		return nil, errors.New("expected the caller-supplied context to be threaded through Extend")
	}
	t.saw = true
	return t.inner.Timestamp(ctx, input, hash)
}

// TestTSACovExtendNoQualifyingProperties covers the Extend* guard for a non-XAdES signature
// (extendQP): without QualifyingProperties, ExtendT must refuse rather than dereference nil.
func TestTSACovExtendNoQualifyingProperties(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	// Plain (non-XAdES) signature: no XAdES properties => no QualifyingProperties.
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}}).
		SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if findQualifyingProperties(etreeEl(sigEl)) != nil {
		t.Skip("signer unexpectedly produced QualifyingProperties; guard not reachable here")
	}
	if err := ExtendT(doc, sigEl, newTestTSA(t), ExtendTOptions{}); err == nil {
		t.Error("ExtendT on a non-XAdES signature should error (no QualifyingProperties)")
	}
}

// TestTSACovExtendTNonDefaultCanonicalization covers extendConfig.c14n()'s non-default branch:
// when Canonicalization is set, the emitted SignatureTimeStamp's ds:CanonicalizationMethod must
// carry that algorithm, not the AlgExcC14N default.
func TestTSACovExtendTNonDefaultCanonicalization(t *testing.T) {
	signer, _, _ := besSignerTS(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := signer.SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if err := ExtendT(doc, sigEl, newTestTSA(t), ExtendTOptions{Canonicalization: AlgC14N11}); err != nil {
		t.Fatalf("extend T: %v", err)
	}
	usp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "UnsignedProperties"), "UnsignedSignatureProperties")
	ts := xadesChild(usp, "SignatureTimeStamp")
	if ts == nil {
		t.Fatal("SignatureTimeStamp not added")
	}
	cm := childElem(ts, NamespaceDS, elemCanonicalizationMethod)
	if cm == nil {
		t.Fatal("SignatureTimeStamp has no ds:CanonicalizationMethod")
	}
	if got := cm.SelectAttrValue(attrAlgorithm, ""); got != string(AlgC14N11) {
		t.Errorf("CanonicalizationMethod = %q, want the supplied %q (c14n() ignored the override)", got, AlgC14N11)
	}
}

// TestTSACovExtendTContextThreaded covers extendConfig.ctx()'s non-default branch: a non-nil
// Context must be threaded through to the TSA, not replaced by context.Background().
func TestTSACovExtendTContextThreaded(t *testing.T) {
	signer, _, _ := besSignerTS(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := signer.SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	tsa := &extcovCtxTSA{inner: newTestTSA(t)}
	ctx := context.WithValue(context.Background(), tsa.key, "carried")
	if err := ExtendT(doc, sigEl, tsa, ExtendTOptions{Context: ctx}); err != nil {
		t.Fatalf("extend T with supplied context: %v", err)
	}
	if !tsa.saw {
		t.Error("TSA never observed the caller-supplied context value")
	}
}

// TestTSACovCompleteRefsDigestOverride covers CompleteRefs.digest()'s non-default branch
// (xades_c.go:28): when Digest is set, the certificate/revocation references use that algorithm
// rather than the SHA-256 default.
func TestTSACovCompleteRefsDigestOverride(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	crlDER := testCRL(t, ca, caKey)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).
		SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	refs := &CompleteRefs{
		Certificates: []*x509.Certificate{ca},
		CRLs:         [][]byte{crlDER},
		Digest:       AlgSHA512,
	}
	if err := ExtendC(doc, sigEl, refs, ExtendCOptions{}); err != nil {
		t.Fatalf("extend C: %v", err)
	}
	usp := xadesChild(xadesChild(findQualifyingProperties(etreeEl(sigEl)), "UnsignedProperties"), "UnsignedSignatureProperties")
	certRefs, revRefs, err := parseCompleteRefs(usp)
	if err != nil {
		t.Fatal(err)
	}
	if len(certRefs) != 1 {
		t.Fatalf("certRefs = %d, want 1", len(certRefs))
	}
	if certRefs[0].DigestMethod != AlgSHA512 {
		t.Errorf("Cert ref DigestMethod = %q, want overridden %q", certRefs[0].DigestMethod, AlgSHA512)
	}
	if len(revRefs) != 1 {
		t.Fatalf("revRefs = %d, want 1", len(revRefs))
	}
	if revRefs[0].DigestMethod != AlgSHA512 {
		t.Errorf("CRL ref DigestMethod = %q, want overridden %q", revRefs[0].DigestMethod, AlgSHA512)
	}
}

// TestTSACovObjectReferenceTarget covers objectReferenceTarget's reject/accept branches
// (xades_properties.go:171): only a "#id" same-document reference is accepted; anything else errors.
func TestTSACovObjectReferenceTarget(t *testing.T) {
	t.Run("rejects", func(t *testing.T) {
		for _, bad := range []string{"", "#", "ref1", "http://x/#ref", " #ref"} {
			id, err := objectReferenceTarget(bad)
			if err == nil {
				t.Errorf("objectReferenceTarget(%q) = (%q, nil), want an error", bad, id)
			}
		}
	})
	t.Run("accepts", func(t *testing.T) {
		id, err := objectReferenceTarget("#ref1")
		if err != nil {
			t.Fatalf("objectReferenceTarget(%q) errored: %v", "#ref1", err)
		}
		if id != "ref1" {
			t.Errorf("objectReferenceTarget(%q) = %q, want %q", "#ref1", id, "ref1")
		}
	})
}

// TestTSACovIndividualDataObjectsTimeStampBadRef covers objectReferenceTarget reached via the
// data-object-timestamp build path (extend.go:180): an ObjectReference that is not a "#id" reference
// must propagate the error out of signing, not be silently dropped.
func TestTSACovIndividualDataObjectsTimeStampBadRef(t *testing.T) {
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	tsa := newTestTSA(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	signer := &Signer{
		Key:   leafKey,
		Certs: []*x509.Certificate{leaf},
		TSA:   tsa,
		XAdES: &XAdESProperties{
			DataObjectTimeStamps: []DataObjectTimeStamp{{ObjectReferences: []string{"ref1"}}}, // missing '#'
		},
	}
	if _, err := signer.SignEnveloped(doc, doc.Root()); err == nil {
		t.Error("signing with a non-#id ObjectReference should error")
	}
}
