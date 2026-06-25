package xmldsig

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
)

// issuedCert creates a certificate signed by (parent, parentKey). isCA sets BasicConstraints; a
// zero notAfter means a wide-open validity period.
func issuedCert(t *testing.T, cn string, serial int64, isCA bool, parent *x509.Certificate, parentKey *rsa.PrivateKey, notBefore, notAfter time.Time) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if notAfter.IsZero() {
		notBefore, notAfter = time.Unix(0, 0), time.Unix(1<<31, 0)
	}
	ku := x509.KeyUsageDigitalSignature
	if isCA {
		ku |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: notBefore, NotAfter: notAfter, KeyUsage: ku,
		BasicConstraintsValid: isCA, IsCA: isCA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestValidateCryptoFailureDominatesChain(t *testing.T) {
	// EN 319 102-1 §5.3.4 step 5(f): a cryptographic failure (TOTAL-FAILED) dominates an
	// untrusted-chain INDETERMINATE. A signature with BOTH a bad SignatureValue and untrusted roots
	// must read TOTAL-FAILED/SIG_CRYPTO_FAILURE, not INDETERMINATE/NO_CERTIFICATE_CHAIN_FOUND.
	doc, sigEl, _ := validBES(t)
	sv := childElem(sigEl, NamespaceDS, elemSignatureValue)
	raw, err := decodeBase64(sv.Text())
	if err != nil {
		t.Fatal(err)
	}
	raw[0] ^= 0xFF
	sv.SetText(base64.StdEncoding.EncodeToString(raw))

	rep := (&Verifier{Roots: x509.NewCertPool()}).Validate(doc, sigEl, ProcessBasic) // untrusted (empty) roots
	if rep.Indication != Failed || rep.SubIndication != SigCryptoFailure {
		t.Errorf("got %s/%s, want TOTAL-FAILED/SIG_CRYPTO_FAILURE", rep.Indication, rep.SubIndication)
	}
}

func TestValidateCertValueUnion(t *testing.T) {
	// EN 319 132-1 §5.2.6 "Other Certificates": a B-LT signature whose intermediate CA is present
	// ONLY in CertificateValues (not ds:KeyInfo) must still chain to the root.
	root, rootKey := testCA(t)
	inter, interKey := issuedCert(t, "Intermediate", 10, true, root, rootKey, time.Time{}, time.Time{})
	leaf, leafKey := issuedCert(t, "Leaf", 11, false, inter, interKey, time.Time{}, time.Time{})
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}). // only the leaf in KeyInfo
														SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if err := Extend(doc, sigEl, LevelLT, ExtendOptions{ValidationData: &ValidationData{Certificates: []*x509.Certificate{inter}}}); err != nil {
		t.Fatal(err)
	}
	roots := rootsOf(root)
	// Core Verify lacks the intermediate (it is not in KeyInfo) → no chain.
	if _, err := (&Verifier{Roots: roots}).Verify(doc, sigEl); err == nil {
		t.Fatal("core Verify should fail: the intermediate is only in CertificateValues")
	}
	// VerifyXAdES feeds CertificateValues into chain building → chains.
	if rep := (&Verifier{Roots: roots}).Validate(doc, sigEl, ProcessBasic); rep.Indication != Passed {
		t.Errorf("with CertificateValues union: got %s/%s, want TOTAL-PASSED (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

func TestValidateOutOfBounds(t *testing.T) {
	// EN 319 102-1 §5.2.6 step 7: an expired signing certificate, validated at current time with no
	// proof of earlier existence, is INDETERMINATE/OUT_OF_BOUNDS_NO_POE (not a chain failure).
	root, rootKey := testCA(t)
	leaf, leafKey := issuedCert(t, "Expired Leaf", 12, false, root, rootKey, time.Unix(1000, 0), time.Unix(2000, 0))
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).
		SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	rep := (&Verifier{Roots: rootsOf(root)}).Validate(doc, sigEl, ProcessBasic)
	if rep.Indication != Indeterminate || rep.SubIndication != OutOfBoundsNoPOE {
		t.Errorf("expired leaf: got %s/%s, want INDETERMINATE/OUT_OF_BOUNDS_NO_POE (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

func TestValidateExpiredIntermediateIsChainFailure(t *testing.T) {
	// §5.2.6: OUT_OF_BOUNDS (step 7) is the SIGNING cert's validity only. An expired INTERMEDIATE
	// (signing leaf still valid) is an ordinary chain failure (step e), not OUT_OF_BOUNDS.
	root, rootKey := testCA(t)
	inter, interKey := issuedCert(t, "Expired Intermediate", 20, true, root, rootKey, time.Unix(1000, 0), time.Unix(2000, 0))
	leaf, leafKey := issuedCert(t, "Leaf", 21, false, inter, interKey, time.Time{}, time.Time{}) // wide-open leaf
	doc := parseDoc(t, `<doc><content>x</content></doc>`)
	sigEl, err := (&Signer{Key: leafKey, Certs: []*x509.Certificate{leaf}, XAdES: &XAdESProperties{}}).
		SignEnveloped(doc, doc.Root())
	if err != nil {
		t.Fatal(err)
	}
	if err := Extend(doc, sigEl, LevelLT, ExtendOptions{ValidationData: &ValidationData{Certificates: []*x509.Certificate{inter}}}); err != nil {
		t.Fatal(err)
	}
	rep := (&Verifier{Roots: rootsOf(root)}).Validate(doc, sigEl, ProcessBasic)
	if rep.Indication != Indeterminate || rep.SubIndication != CertificateChainGeneralFailure {
		t.Errorf("expired intermediate: got %s/%s, want INDETERMINATE/CERTIFICATE_CHAIN_GENERAL_FAILURE (detail: %s)", rep.Indication, rep.SubIndication, rep.Detail)
	}
}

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
	rep := (&Verifier{Roots: roots}).Validate(doc, sigEl, ProcessBasic)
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
			rep := v.Validate(doc, sigEl, ProcessBasic)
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

	rep := (&Verifier{Roots: rootsOf(ca), TSARoots: tsa.roots}).Validate(doc, sigEl, ProcessBasic)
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
	if rep := (&Verifier{Roots: rootsOf(ca)}).Validate(doc, coreSig, ProcessBasic); rep.Indication != Failed || rep.SubIndication != FormatFailure {
		t.Errorf("non-XAdES signature: got %s/%s, want TOTAL-FAILED/FORMAT_FAILURE", rep.Indication, rep.SubIndication)
	}
	// A structurally invalid element does not parse as a Signature.
	bad := etree.NewDocument()
	badEl := bad.CreateElement("notASignature")
	if rep := (&Verifier{Roots: roots}).Validate(bad, badEl, ProcessBasic); rep.Indication != Failed || rep.SubIndication != FormatFailure {
		t.Errorf("malformed element: got %s/%s, want TOTAL-FAILED/FORMAT_FAILURE", rep.Indication, rep.SubIndication)
	}
}

// TestValidateUnknownProcess pins the Validate dispatcher's default: an out-of-range
// ValidationProcess fails closed (INDETERMINATE with a clear detail), never silently running Basic.
func TestValidateUnknownProcess(t *testing.T) {
	rep := (&Verifier{}).Validate(nil, nil, ValidationProcess(99))
	if rep.Indication != Indeterminate || !strings.Contains(rep.Detail, "unknown validation process") {
		t.Fatalf("unknown process: got %s (%q), want INDETERMINATE with an 'unknown validation process' detail", rep.Indication, rep.Detail)
	}
}
