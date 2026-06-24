package xmldsig

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/beevik/etree"
	"github.com/digitorus/timestamp"
)

// tsacovRespServer stands up an httptest TSA endpoint that mints a real RFC 3161 TimeStampResp from
// the given testTSA. The handler parses the POSTed TimeStampReq, echoes its message imprint into a
// timestamp.Timestamp, and writes the COMPLETE response DER returned by CreateResponseWithOpts — the
// body HTTPTSAClient.Timestamp feeds to timestamp.ParseResponse. It records the last request's
// Content-Type so the test can assert the production client set the RFC 3161 media type.
func tsacovRespServer(t *testing.T, tsa *testTSA) (srv *httptest.Server, gotContentType, gotMethod *string) {
	t.Helper()
	var ct, method string
	gotContentType, gotMethod = &ct, &method
	h := func(w http.ResponseWriter, r *http.Request) {
		ct = r.Header.Get("Content-Type")
		method = r.Method
		reqDER, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		req, err := timestamp.ParseRequest(reqDER)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ts := &timestamp.Timestamp{
			HashAlgorithm:     req.HashAlgorithm,
			HashedMessage:     req.HashedMessage,
			Time:              tsa.now,
			SerialNumber:      big.NewInt(1),
			Policy:            asn1.ObjectIdentifier{1, 2, 3, 4, 1},
			Certificates:      []*x509.Certificate{tsa.caCert},
			AddTSACertificate: true,
		}
		respDER, err := ts.CreateResponseWithOpts(tsa.cert, tsa.key, crypto.SHA256)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/timestamp-reply")
		_, _ = w.Write(respDER)
	}
	srv = httptest.NewServer(http.HandlerFunc(h))
	t.Cleanup(srv.Close)
	return srv, gotContentType, gotMethod
}

// TestTSACovHTTPClientRoundTrip exercises NewHTTPTSAClient + Timestamp end-to-end against a live
// httptest TSA: the returned token must parse as an RFC 3161 TimeStampToken whose message imprint is
// the SHA-256 of the requested input, and the production client must POST the RFC 3161 media type.
func TestTSACovHTTPClientRoundTrip(t *testing.T) {
	tsa := newTestTSA(t)
	srv, gotCT, gotMethod := tsacovRespServer(t, tsa)

	c := NewHTTPTSAClient(srv.URL)
	input := []byte("over-this-octet-stream")
	tokenDER, err := c.Timestamp(context.Background(), input, crypto.SHA256)
	if err != nil {
		t.Fatalf("Timestamp: %v", err)
	}
	if len(tokenDER) == 0 {
		t.Fatal("empty token returned")
	}
	if *gotMethod != http.MethodPost {
		t.Errorf("TSA request method = %q, want POST", *gotMethod)
	}
	if *gotCT != "application/timestamp-query" {
		t.Errorf("request Content-Type = %q, want application/timestamp-query", *gotCT)
	}

	// The returned RawToken must itself be a valid TimeStampToken bound to our imprint.
	parsed, err := timestamp.Parse(tokenDER)
	if err != nil {
		t.Fatalf("returned token does not parse: %v", err)
	}
	want := sha256.Sum256(input)
	if !bytes.Equal(parsed.HashedMessage, want[:]) {
		t.Errorf("token imprint = %x, want %x", parsed.HashedMessage, want[:])
	}
}

// TestTSACovHTTPClientPolicyAndHeader covers the PolicyOID and extra-Header branches of Timestamp:
// the requested policy must reach the TSA request, and custom headers must be forwarded.
func TestTSACovHTTPClientPolicyAndHeader(t *testing.T) {
	tsa := newTestTSA(t)
	var sawPolicy asn1.ObjectIdentifier
	var sawHeader string
	h := func(w http.ResponseWriter, r *http.Request) {
		sawHeader = r.Header.Get("X-Tsacov")
		reqDER, _ := io.ReadAll(r.Body)
		req, err := timestamp.ParseRequest(reqDER)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		sawPolicy = req.TSAPolicyOID
		ts := &timestamp.Timestamp{
			HashAlgorithm:     req.HashAlgorithm,
			HashedMessage:     req.HashedMessage,
			Time:              tsa.now,
			SerialNumber:      big.NewInt(1),
			Policy:            asn1.ObjectIdentifier{1, 2, 3, 4, 9},
			Certificates:      []*x509.Certificate{tsa.caCert},
			AddTSACertificate: true,
		}
		respDER, err := ts.CreateResponseWithOpts(tsa.cert, tsa.key, crypto.SHA256)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(respDER)
	}
	srv := httptest.NewServer(http.HandlerFunc(h))
	defer srv.Close()

	c := &HTTPTSAClient{
		URL:       srv.URL,
		PolicyOID: []int{1, 2, 3, 4, 9},
		Header:    map[string]string{"X-Tsacov": "yes"},
	}
	if _, err := c.Timestamp(context.Background(), []byte("x"), crypto.SHA256); err != nil {
		t.Fatalf("Timestamp: %v", err)
	}
	if sawHeader != "yes" {
		t.Errorf("custom header not forwarded: got %q", sawHeader)
	}
	if !sawPolicy.Equal(asn1.ObjectIdentifier{1, 2, 3, 4, 9}) {
		t.Errorf("requested policy OID = %v, want 1.2.3.4.9", sawPolicy)
	}
}

// TestTSACovHTTPClientErrors covers Timestamp's failure paths: a non-200 HTTP status, a 200 with a
// body that is not a parseable TimeStampResp, and a transport/connection failure. Each must return a
// non-nil error and never a token.
func TestTSACovHTTPClientErrors(t *testing.T) {
	t.Run("non-200 status", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			http.Error(w, "no timestamps for you", http.StatusServiceUnavailable)
		}))
		defer srv.Close()
		tok, err := NewHTTPTSAClient(srv.URL).Timestamp(context.Background(), []byte("x"), crypto.SHA256)
		if err == nil {
			t.Fatal("expected error on non-200 status, got nil")
		}
		if tok != nil {
			t.Errorf("token must be nil on failure, got %d bytes", len(tok))
		}
		if !strings.Contains(err.Error(), "503") {
			t.Errorf("error should report the HTTP status: %v", err)
		}
	})

	t.Run("garbage 200 body", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("this is not a DER-encoded TimeStampResp"))
		}))
		defer srv.Close()
		tok, err := NewHTTPTSAClient(srv.URL).Timestamp(context.Background(), []byte("x"), crypto.SHA256)
		if err == nil {
			t.Fatal("expected parse error on garbage body, got nil")
		}
		if tok != nil {
			t.Errorf("token must be nil on failure, got %d bytes", len(tok))
		}
		if !strings.Contains(err.Error(), "parse TSA response") {
			t.Errorf("error should be a parse failure: %v", err)
		}
	})

	t.Run("empty 200 body", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		tok, err := NewHTTPTSAClient(srv.URL).Timestamp(context.Background(), []byte("x"), crypto.SHA256)
		if err == nil {
			t.Fatal("expected parse error on empty body, got nil")
		}
		if tok != nil {
			t.Errorf("token must be nil on failure, got %d bytes", len(tok))
		}
	})

	t.Run("transport failure", func(t *testing.T) {
		// A server closed before use yields a connection-refused / dial error from client.Do.
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		dead := srv.URL
		srv.Close()
		tok, err := NewHTTPTSAClient(dead).Timestamp(context.Background(), []byte("x"), crypto.SHA256)
		if err == nil {
			t.Fatal("expected transport error, got nil")
		}
		if tok != nil {
			t.Errorf("token must be nil on failure, got %d bytes", len(tok))
		}
		if !strings.Contains(err.Error(), "TSA request") {
			t.Errorf("error should wrap the transport failure: %v", err)
		}
	})

	t.Run("bad URL", func(t *testing.T) {
		// A control character in the URL fails http.NewRequestWithContext before any I/O.
		tok, err := NewHTTPTSAClient("http://\x7f/bad").Timestamp(context.Background(), []byte("x"), crypto.SHA256)
		if err == nil {
			t.Fatal("expected request-build error, got nil")
		}
		if tok != nil {
			t.Errorf("token must be nil on failure, got %d bytes", len(tok))
		}
	})
}

// TestTSACovSignatureTimeStampInputNilSigValue covers the error branch of signatureTimeStampInput
// (timestamp.go:62): a Signature with no SignatureValue element has no imprint input and must be
// rejected rather than canonicalizing a nil apex.
func TestTSACovSignatureTimeStampInputNilSigValue(t *testing.T) {
	doc := etree.NewDocument()
	doc.CreateElement("root")
	sig := &Signature{SigValueEl: nil}

	out, err := signatureTimeStampInput(doc, sig, AlgExcC14N, nil)
	if err == nil {
		t.Fatal("expected error for nil SignatureValue element, got nil")
	}
	if out != nil {
		t.Errorf("output must be nil on error, got %d bytes", len(out))
	}
	if !strings.Contains(err.Error(), "SignatureValue") {
		t.Errorf("error should name the missing SignatureValue element: %v", err)
	}
}

// TestTSACovSignatureTimeStampInputCanonicalizes is the happy-path companion: a present
// SignatureValue element is canonicalized into non-empty octets, so the nil-guard above is shown to
// gate a path that otherwise succeeds.
func TestTSACovSignatureTimeStampInputCanonicalizes(t *testing.T) {
	doc := etree.NewDocument()
	root := doc.CreateElement("ds:Signature")
	root.CreateAttr("xmlns:ds", "http://www.w3.org/2000/09/xmldsig#")
	sv := root.CreateElement("ds:SignatureValue")
	sv.SetText("YmFzZTY0")
	sig := &Signature{SigValueEl: sv}

	out, err := signatureTimeStampInput(doc, sig, AlgExcC14N, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(out) == 0 {
		t.Fatal("canonicalized SignatureValue must be non-empty")
	}
	if !strings.Contains(string(out), "SignatureValue") {
		t.Errorf("canonical output should contain the SignatureValue element: %q", out)
	}
}
