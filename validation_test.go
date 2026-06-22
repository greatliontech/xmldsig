package xmldsig

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"testing"

	"github.com/beevik/etree"
)

// validBES builds a verifiable B-B XAdES signature and its trust roots.
func validBES(t *testing.T) (*etree.Document, *etree.Element, *x509.CertPool) {
	t.Helper()
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).
		SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	return doc, sigEl, rootsOf(ca)
}

func TestValidateSignaturePassed(t *testing.T) {
	doc, sigEl, roots := validBES(t)
	rep := (&Verifier{Roots: roots}).ValidateSignature(doc, sigEl)
	if rep.Indication != Passed || rep.SubIndication != NoSubIndication {
		t.Fatalf("got %s/%s, want TOTAL-PASSED", rep.Indication, rep.SubIndication)
	}
	if len(rep.Chain) == 0 || rep.XAdES == nil {
		t.Errorf("a passed report should carry the chain and the XAdES result")
	}
}

func TestValidateSignatureSubIndications(t *testing.T) {
	cases := []struct {
		name    string
		roots   func(def *x509.CertPool) *x509.CertPool
		policy  *Policy
		tamper  func(t *testing.T, doc *etree.Document, sigEl *etree.Element)
		wantInd Indication
		wantSub SubIndication
	}{
		{
			name: "HASH_FAILURE — signed content altered",
			tamper: func(t *testing.T, doc *etree.Document, sigEl *etree.Element) {
				doc.FindElement("//content").SetText("tampered")
			},
			wantInd: Failed, wantSub: HashFailure,
		},
		{
			name: "SIG_CRYPTO_FAILURE — SignatureValue altered",
			tamper: func(t *testing.T, doc *etree.Document, sigEl *etree.Element) {
				sv := childElem(sigEl, NamespaceDS, elemSignatureValue)
				raw, err := decodeBase64(sv.Text())
				if err != nil {
					t.Fatal(err)
				}
				raw[0] ^= 0xFF
				sv.SetText(base64.StdEncoding.EncodeToString(raw))
			},
			wantInd: Failed, wantSub: SigCryptoFailure,
		},
		{
			name:    "NO_CERTIFICATE_CHAIN_FOUND — untrusted roots",
			roots:   func(def *x509.CertPool) *x509.CertPool { return x509.NewCertPool() },
			wantInd: Indeterminate, wantSub: NoCertificateChainFound,
		},
		{
			name: "NO_SIGNING_CERTIFICATE_FOUND — KeyInfo removed",
			tamper: func(t *testing.T, doc *etree.Document, sigEl *etree.Element) {
				ki := childElem(sigEl, NamespaceDS, elemKeyInfo)
				sigEl.RemoveChild(ki)
			},
			wantInd: Indeterminate, wantSub: NoSigningCertificateFound,
		},
		{
			name:    "CRYPTO_CONSTRAINTS_FAILURE_NO_POE — algorithm disallowed",
			policy:  func() *Policy { p := DefaultPolicy(); p.Signature = map[AlgorithmID]bool{}; return &p }(),
			wantInd: Indeterminate, wantSub: CryptoConstraintsFailureNoPOE,
		},
		{
			name: "SIG_CONSTRAINTS_FAILURE — QualifyingProperties Target altered",
			tamper: func(t *testing.T, doc *etree.Document, sigEl *etree.Element) {
				findQualifyingProperties(sigEl).CreateAttr(attrTarget, "#wrong")
			},
			wantInd: Indeterminate, wantSub: SigConstraintsFailure,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc, sigEl, roots := validBES(t)
			if tc.tamper != nil {
				tc.tamper(t, doc, sigEl)
			}
			if tc.roots != nil {
				roots = tc.roots(roots)
			}
			v := &Verifier{Roots: roots}
			if tc.policy != nil {
				v.Policy = *tc.policy
			}
			rep := v.ValidateSignature(doc, sigEl)
			if rep.Indication != tc.wantInd || rep.SubIndication != tc.wantSub {
				t.Errorf("got %s/%s, want %s/%s (detail: %s)", rep.Indication, rep.SubIndication, tc.wantInd, tc.wantSub, rep.Detail)
			}
		})
	}
}

func TestValidateSignatureTimestampSurfacesIndeterminate(t *testing.T) {
	// Documented 17a scope: a present timestamp that fails (here a bad message imprint) surfaces as
	// INDETERMINATE/SIG_CONSTRAINTS_FAILURE — never a false PASS — until the §5.5 POE layering (17c)
	// gives timestamps their own outcome. Also a second, non-@Target SAV-routing case.
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	tsa := newTestTSA(t)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).
		SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	token, err := tsa.Timestamp(context.Background(), []byte("not the signature value"), crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	ensureUnsignedSignatureProperties(findQualifyingProperties(sigEl)).
		AddChild(buildXAdESTimeStamp("SignatureTimeStamp", nil, AlgExcC14N, token))

	rep := (&Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots}).ValidateSignature(doc, sigEl)
	if rep.Indication != Indeterminate || rep.SubIndication != SigConstraintsFailure {
		t.Errorf("bad timestamp: got %s/%s, want INDETERMINATE/SIG_CONSTRAINTS_FAILURE (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

func TestValidateSignatureFormatFailure(t *testing.T) {
	roots := func() *x509.CertPool { _, _, r := validBES(t); return r }()
	// A core (non-XAdES) signature has no QualifyingProperties.
	ca, caKey := testCA(t)
	leaf, leafKey := testLeaf(t, ca, caKey)
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	coreSig, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}}).SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if rep := (&Verifier{Roots: rootsOf(ca)}).ValidateSignature(doc, coreSig); rep.Indication != Failed || rep.SubIndication != FormatFailure {
		t.Errorf("non-XAdES signature: got %s/%s, want TOTAL-FAILED/FORMAT_FAILURE", rep.Indication, rep.SubIndication)
	}
	// A structurally invalid element does not parse as a Signature.
	bad := etree.NewDocument()
	badEl := bad.CreateElement("notASignature")
	if rep := (&Verifier{Roots: roots}).ValidateSignature(bad, badEl); rep.Indication != Failed || rep.SubIndication != FormatFailure {
		t.Errorf("malformed element: got %s/%s, want TOTAL-FAILED/FORMAT_FAILURE", rep.Indication, rep.SubIndication)
	}
}
