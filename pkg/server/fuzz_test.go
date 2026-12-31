// Copyright 2026 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package server

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/digitorus/timestamp"

	"github.com/sigstore/timestamp-authority/v3/internal/metrics"
	tsx509 "github.com/sigstore/timestamp-authority/v3/pkg/x509"
)

// OSS-Fuzz compiles this file without the other test files, and with its own
// version of the testing package. So nothing in this file can use the helpers
// from the other tests.

// fuzzServer returns a server that accepts extensions. Its certificate is
// self-signed, which New wouldn't allow.
var fuzzServer = sync.OnceValue(func() *Server {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(0, 0), NotAfter: time.Now().AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		panic(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return &Server{
		Signer: key, CertChain: []*x509.Certificate{cert}, Hash: crypto.SHA256, AllowExtensions: true,
		DefaultPolicy: tsx509.PolicyOID, AcceptedPolicies: []asn1.ObjectIdentifier{tsx509.PolicyOID},
		metrics: metrics.New(cert.NotAfter),
	}
})

// fuzz sends body to the server, which must either refuse it as a bad request or
// return a timestamp that matches it.
func fuzz(t *testing.T, contentType string, body []byte, parse func([]byte) (*timestamp.Request, error)) {
	r := httptest.NewRequest(http.MethodPost, timestampPath, bytes.NewReader(body))
	r.Header.Set("Content-Type", contentType)
	w := httptest.NewRecorder()
	fuzzServer().ServeHTTP(w, r)
	if got := w.Header().Get("Content-Type"); w.Code == http.StatusBadRequest && (got == replyType) != (contentType == queryType) {
		t.Errorf("got an error of type %q", got)
	}
	switch {
	case w.Code == http.StatusBadRequest, w.Code == http.StatusUnprocessableEntity && len(body) == 0:
		return
	case w.Code != http.StatusOK:
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	req, err := parse(body)
	if err != nil {
		t.Fatalf("signed a request that doesn't parse: %v", err)
	}
	ts, err := timestamp.ParseResponse(w.Body.Bytes())
	if err != nil {
		t.Fatalf("signed something that doesn't parse: %v", err)
	}
	if ts.HashAlgorithm != req.HashAlgorithm || !bytes.Equal(ts.HashedMessage, req.HashedMessage) {
		t.Errorf("signed %v %x, want %v %x", ts.HashAlgorithm, ts.HashedMessage, req.HashAlgorithm, req.HashedMessage)
	}
	if (ts.Nonce == nil) != (req.Nonce == nil) || ts.Nonce != nil && ts.Nonce.Cmp(req.Nonce) != 0 {
		t.Errorf("got nonce %v, want %v", ts.Nonce, req.Nonce)
	}
	if len(req.TSAPolicyOID) > 0 && !ts.Policy.Equal(req.TSAPolicyOID) {
		t.Errorf("got policy %v, want %v", ts.Policy, req.TSAPolicyOID)
	}
	if ts.Qualified {
		t.Error("signed a qualified timestamp")
	}
}

func FuzzParseDERRequest(f *testing.F) {
	for _, edit := range []func(*timestamp.Request){
		func(*timestamp.Request) {},
		func(r *timestamp.Request) { r.Certificates = true },
		func(r *timestamp.Request) { r.Nonce = big.NewInt(-1) },
		func(r *timestamp.Request) { r.TSAPolicyOID = tsx509.PolicyOID },
		func(r *timestamp.Request) { r.TSAPolicyOID = asn1.ObjectIdentifier{1, 2, 3} },
		func(r *timestamp.Request) {
			r.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: []byte{5, 0}}}
		},
		func(r *timestamp.Request) {
			r.ExtraExtensions = []pkix.Extension{{Id: qcStatements, Value: []byte{0x30, 0}}}
		},
	} {
		req := &timestamp.Request{HashAlgorithm: crypto.SHA256, HashedMessage: make([]byte, 32)}
		edit(req)
		der, err := req.Marshal()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(der)
	}
	f.Fuzz(func(t *testing.T, body []byte) { fuzz(t, queryType, body, parseDER) })
}

func FuzzParseJSONRequest(f *testing.F) {
	const start = `{"artifactHash":"LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=","hashAlgorithm":"sha256"`
	f.Add([]byte(start + `}`))
	f.Add([]byte(start + `,"certificates":true,"nonce":-1}`))
	f.Add([]byte(start + `,"nonce":null}`))
	f.Add([]byte(start + `,"tsaPolicyOID":"1.3.6.1.4.1.57264.2"}`))
	f.Add([]byte(start + `,"hashAlgorithm":"sha512"}`))
	f.Fuzz(func(t *testing.T, body []byte) { fuzz(t, jsonType, body, parseJSON) })
}
