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
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"

	"github.com/sigstore/timestamp-authority/v3/internal/testcert"
	"github.com/sigstore/timestamp-authority/v3/pkg/verification"
	tsx509 "github.com/sigstore/timestamp-authority/v3/pkg/x509"
)

const artifact = "hello"

// Failure codes as they appear in a DER response (RFC 3161, section 2.4.2).
const (
	badAlg              = "\x03\x02\x07\x80"
	badRequest          = "\x03\x02\x05\x20"
	badDataFormat       = "\x03\x02\x02\x04"
	unacceptedPolicy    = "\x03\x03\x00\x00\x01"
	unacceptedExtension = "\x03\x04\x07\x00\x00\x80"
	systemFailure       = "\x03\x05\x06\x00\x00\x00\x40"
)

var (
	digest    = sha256.Sum256([]byte(artifact))
	digest64  = base64.StdEncoding.EncodeToString(digest[:])
	customOID = asn1.ObjectIdentifier{1, 2, 3, 4, 5}
	extension = pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: []byte{1, 2, 3, 4}}
)

func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	time.Local = time.FixedZone("", 3600) // to find timestamps that aren't in UTC
	os.Exit(m.Run())
}

// newServer returns a server with a new P-384 key and chain, unless edit changes that.
func newServer(t testing.TB, edit func(*Config)) *Server {
	t.Helper()
	config := Config{Signer: testcert.ECDSA(t)}
	if edit != nil {
		edit(&config)
	}
	if config.CertChain == nil {
		config.CertChain = testcert.Chain(t, config.Signer)
	}
	s, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// do sends a request. The headers alternate between names and values.
func do(s *Server, method, path string, body []byte, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, bytes.NewReader(body))
	for i := 0; i < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func post(s *Server, contentType string, body []byte) *httptest.ResponseRecorder {
	return do(s, "POST", timestampPath, body, "Content-Type", contentType)
}

// checkRefused checks the error response to a request with the given content
// type. DER requests get DER, and JSON requests get JSON.
func checkRefused(t *testing.T, w *httptest.ResponseRecorder, contentType string, status int, message, failure string) {
	t.Helper()
	wantType, want := jsonType, fmt.Sprintf(`{"code":%d,"message":%q}`, status, message)
	if contentType == queryType {
		element := func(tag byte, content string) string { return string([]byte{tag, byte(len(content))}) + content }
		wantType = replyType
		want = element(0x30, element(0x30, "\x02\x01\x02"+element(0x30, element(0x0c, message))+failure))
	}
	if w.Code != status || w.Body.String() != want {
		t.Errorf("got %d %q, want %d %q", w.Code, w.Body, status, want)
	}
	if got := w.Header().Get("Content-Type"); got != wantType {
		t.Errorf("got type %q, want %q", got, wantType)
	}
}

// query returns a DER request for the artifact, unless edit changes that.
func query(t testing.TB, edit func(*timestamp.Request)) []byte {
	t.Helper()
	req := &timestamp.Request{HashAlgorithm: crypto.SHA256, HashedMessage: digest[:], Certificates: true, Nonce: big.NewInt(42)}
	if edit != nil {
		edit(req)
	}
	der, err := req.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// rawQuery returns a DER request for the artifact's digest with any version and hash algorithm.
func rawQuery(t testing.TB, version int, hash ...int) []byte {
	t.Helper()
	type imprint struct {
		Hash   pkix.AlgorithmIdentifier
		Digest []byte
	}
	der, err := asn1.Marshal(struct {
		Version int
		Imprint imprint
	}{version, imprint{pkix.AlgorithmIdentifier{Algorithm: hash}, digest[:]}})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// jsonQuery returns a minimal JSON request for the artifact with one field changed or added.
func jsonQuery(field, value string) []byte {
	fields := map[string]json.RawMessage{"artifactHash": json.RawMessage(`"` + digest64 + `"`), "hashAlgorithm": json.RawMessage(`"sha256"`)}
	if field != "" {
		fields[field] = json.RawMessage(value)
	}
	body, err := json.Marshal(fields)
	if err != nil {
		panic(err)
	}
	return body
}

// verify checks that w holds a new timestamp for the artifact.
func verify(t *testing.T, s *Server, w *httptest.ResponseRecorder) *timestamp.Timestamp {
	t.Helper()
	if got := w.Header().Get("Content-Type"); w.Code/100 != 2 || got != replyType {
		t.Fatalf("got status %d, type %q: %s", w.Code, got, w.Body)
	}
	chain := s.CertChain
	ts, err := verification.VerifyTimestampResponse(w.Body.Bytes(), strings.NewReader(artifact), verification.VerifyOpts{
		TSACertificate: chain[0], Intermediates: chain[1 : len(chain)-1], Roots: chain[len(chain)-1:],
	})
	if err != nil {
		t.Fatalf("verifying the timestamp: %v", err)
	}
	if age := time.Since(ts.Time); age < 0 || age > 10*time.Second || ts.Time.Location() != time.UTC {
		t.Errorf("got time %v", ts.Time)
	}
	if ts.Accuracy != time.Second || ts.SerialNumber.Sign() <= 0 || ts.Qualified || ts.Ordering {
		t.Errorf("got accuracy %v, serial number %v, qualified %v, ordering %v", ts.Accuracy, ts.SerialNumber, ts.Qualified, ts.Ordering)
	}
	return ts
}

func TestTimestamp(t *testing.T) {
	hashed := func(hash crypto.Hash) []byte {
		h := hash.New()
		h.Write([]byte(artifact))
		return h.Sum(nil)
	}
	inDER := func(edit func(*timestamp.Request)) []byte { return query(t, edit) }
	inJSON := func(format string, args ...any) []byte { return fmt.Appendf(nil, format, args...) }
	s := newServer(t, nil)
	for _, tc := range []struct {
		name        string
		contentType string
		body        []byte
		hash        crypto.Hash
		certs       int
		nonce       *big.Int
	}{
		{"DER", queryType, inDER(nil), crypto.SHA256, 1, big.NewInt(42)},
		{"DER, no options", queryType, inDER(func(r *timestamp.Request) { r.Certificates, r.Nonce = false, nil }), crypto.SHA256, 0, nil},
		{"DER, SHA-384", queryType, inDER(func(r *timestamp.Request) { r.HashAlgorithm, r.HashedMessage = crypto.SHA384, hashed(crypto.SHA384) }), crypto.SHA384, 1, big.NewInt(42)},
		{"DER, SHA-512", queryType, inDER(func(r *timestamp.Request) { r.HashAlgorithm, r.HashedMessage = crypto.SHA512, hashed(crypto.SHA512) }), crypto.SHA512, 1, big.NewInt(42)},
		{"DER, default policy", queryType, inDER(func(r *timestamp.Request) { r.TSAPolicyOID = tsx509.PolicyOID }), crypto.SHA256, 1, big.NewInt(42)},
		{"JSON", jsonType, inJSON(`{"artifactHash":%q,"hashAlgorithm":"sha256","certificates":true,"nonce":42}`, digest64), crypto.SHA256, 1, big.NewInt(42)},
		{"JSON, no options", jsonType, jsonQuery("", ""), crypto.SHA256, 0, nil},
		{"JSON, SHA-384", jsonType, inJSON(`{"artifactHash":%q,"hashAlgorithm":"sha384"}`, base64.StdEncoding.EncodeToString(hashed(crypto.SHA384))), crypto.SHA384, 0, nil},
		{"JSON, SHA-512", jsonType, inJSON(`{"artifactHash":%q,"hashAlgorithm":"SHA512"}`, base64.StdEncoding.EncodeToString(hashed(crypto.SHA512))), crypto.SHA512, 0, nil},
		{"JSON, default policy", jsonType, jsonQuery("tsaPolicyOID", `"1.3.6.1.4.1.57264.2"`), crypto.SHA256, 0, nil},
		{"JSON, 64-bit nonce", jsonType, jsonQuery("nonce", "18446744073709551615"), crypto.SHA256, 0, new(big.Int).SetUint64(1<<64 - 1)},
		{"content type with a parameter", "Application/JSON; charset=utf-8", jsonQuery("", ""), crypto.SHA256, 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := post(s, tc.contentType, tc.body)
			ts := verify(t, s, w)
			if w.Code != http.StatusOK {
				t.Errorf("got status %d", w.Code)
			}
			if ts.HashAlgorithm != tc.hash || len(ts.Certificates) != tc.certs || len(ts.Extensions) != 0 || !ts.Policy.Equal(tsx509.PolicyOID) {
				t.Errorf("got %v, %d certificates, extensions %v, policy %v", ts.HashAlgorithm, len(ts.Certificates), ts.Extensions, ts.Policy)
			}
			if (ts.Nonce == nil) != (tc.nonce == nil) || tc.nonce != nil && ts.Nonce.Cmp(tc.nonce) != 0 {
				t.Errorf("got nonce %v, want %v", ts.Nonce, tc.nonce)
			}
			for name, want := range map[string]string{
				"Cache-Control":   "no-cache, no-store, no-transform, must-revalidate, private, max-age=0",
				"Expires":         "Thu, 01 Jan 1970 00:00:00 GMT",
				"Pragma":          "no-cache",
				"X-Accel-Expires": "0",
			} {
				if got := w.Header().Get(name); got != want {
					t.Errorf("got %s %q, want %q", name, got, want)
				}
			}
		})
	}
}

func TestKeyTypes(t *testing.T) {
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	pq := func(params mldsa.Parameters) crypto.Signer {
		key, _ := mldsa.GenerateKey(params)
		return key
	}
	for _, tc := range []struct {
		name       string
		key        crypto.Signer
		hash       crypto.Hash
		wantDigest asn1.ObjectIdentifier
		wantPolicy asn1.ObjectIdentifier
	}{
		{"ECDSA P-384", testcert.ECDSA(t), 0, pkcs7.OIDDigestAlgorithmSHA256, tsx509.PolicyOID},
		{"ECDSA P-384 with SHA-384", testcert.ECDSA(t), crypto.SHA384, pkcs7.OIDDigestAlgorithmSHA384, tsx509.PolicyOID},
		{"ECDSA P-521", p521, 0, pkcs7.OIDDigestAlgorithmSHA256, tsx509.PolicyOID},
		{"ECDSA P-521 with SHA-512", p521, crypto.SHA512, pkcs7.OIDDigestAlgorithmSHA512, tsx509.PolicyOID},
		{"ML-DSA-44", pq(mldsa.MLDSA44()), 0, pkcs7.OIDDigestAlgorithmSHA512, tsx509.PolicyOIDPQC},
		{"ML-DSA-65", pq(mldsa.MLDSA65()), 0, pkcs7.OIDDigestAlgorithmSHA512, tsx509.PolicyOIDPQC},
		{"ML-DSA-87", pq(mldsa.MLDSA87()), 0, pkcs7.OIDDigestAlgorithmSHA512, tsx509.PolicyOIDPQC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newServer(t, func(c *Config) { c.Signer, c.Hash = tc.key, tc.hash })
			ts := verify(t, s, post(s, queryType, query(t, nil)))
			if !ts.Policy.Equal(tc.wantPolicy) {
				t.Errorf("got policy %v, want %v", ts.Policy, tc.wantPolicy)
			}
			p7, err := pkcs7.Parse(ts.RawToken)
			if err != nil || len(p7.Signers) != 1 {
				t.Fatalf("got %v, %v", p7, err)
			}
			if got := p7.Signers[0].DigestAlgorithm.Algorithm; !got.Equal(tc.wantDigest) {
				t.Errorf("got digest algorithm %v, want %v", got, tc.wantDigest)
			}
		})
	}
}

// Only the timestamping key has to be one of the types above.
func TestCAKeyTypes(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	root := testcert.CA(t, "root", rsaKey)
	intermediate := testcert.Intermediate(t, root, p256)
	s := newServer(t, func(c *Config) {
		c.IncludeChain = true
		c.CertChain = []*x509.Certificate{testcert.TSA(t, intermediate, c.Signer), intermediate.Cert, root.Cert}
	})
	verify(t, s, post(s, queryType, query(t, nil)))
}

// TestPolicies checks which policies the server accepts, for each way to configure them.
func TestPolicies(t *testing.T) {
	const refused = "unaccepted policy: requested TSA policy is not supported by the TSA"
	for _, tc := range []struct {
		name             string
		pqc              bool
		defaultPolicy    asn1.ObjectIdentifier
		acceptedPolicies []asn1.ObjectIdentifier
		request          asn1.ObjectIdentifier
		want             asn1.ObjectIdentifier // nil if refused
	}{
		{name: "none requested", want: tsx509.PolicyOID},
		{name: "default requested", request: tsx509.PolicyOID, want: tsx509.PolicyOID},
		{name: "unknown requested", request: customOID},
		{name: "ML-DSA, post-quantum requested", pqc: true, request: tsx509.PolicyOIDPQC, want: tsx509.PolicyOIDPQC},
		{name: "ML-DSA, classical requested", pqc: true, request: tsx509.PolicyOID},
		{name: "ML-DSA, custom default", pqc: true, defaultPolicy: customOID, want: customOID},
		{name: "custom default", defaultPolicy: customOID, want: customOID},
		{name: "custom default, Sigstore requested", defaultPolicy: customOID, request: tsx509.PolicyOID},
		{name: "custom accepted", acceptedPolicies: []asn1.ObjectIdentifier{tsx509.PolicyOID, customOID}, request: customOID, want: customOID},
		{name: "default not in the accepted ones, requested", acceptedPolicies: []asn1.ObjectIdentifier{customOID}, request: tsx509.PolicyOID},
		{name: "default not in the accepted ones, none requested", acceptedPolicies: []asn1.ObjectIdentifier{customOID}, want: tsx509.PolicyOID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newServer(t, func(c *Config) {
				c.DefaultPolicy, c.AcceptedPolicies = tc.defaultPolicy, tc.acceptedPolicies
				if tc.pqc {
					c.Signer = testcert.MLDSA(t)
				}
			})
			asJSON := jsonQuery("", "")
			if tc.request != nil {
				asJSON = jsonQuery("tsaPolicyOID", `"`+tc.request.String()+`"`)
			}
			for contentType, body := range map[string][]byte{queryType: query(t, func(r *timestamp.Request) { r.TSAPolicyOID = tc.request }), jsonType: asJSON} {
				w := post(s, contentType, body)
				if tc.want == nil {
					checkRefused(t, w, contentType, 400, refused, unacceptedPolicy)
				} else if ts := verify(t, s, w); !ts.Policy.Equal(tc.want) {
					t.Errorf("%s: got policy %v, want %v", contentType, ts.Policy, tc.want)
				}
			}
		})
	}
}

func TestOptions(t *testing.T) {
	extended := func(extensions ...pkix.Extension) []byte {
		return query(t, func(r *timestamp.Request) { r.ExtraExtensions = extensions })
	}
	const refused = "unaccepted extension: requested extensions are not supported by the TSA"

	s := newServer(t, func(c *Config) { c.Created = true })
	if w := post(s, queryType, query(t, nil)); w.Code != http.StatusCreated || verify(t, s, w) == nil {
		t.Errorf("Created: got status %d", w.Code)
	}
	if w := do(s, "GET", certChainPath, nil); w.Code != http.StatusOK {
		t.Errorf("Created: got status %d for the certificate chain", w.Code)
	}

	s = newServer(t, func(c *Config) { c.IncludeChain = true })
	ts := verify(t, s, post(s, queryType, query(t, nil)))
	if !reflect.DeepEqual(ts.Certificates, s.CertChain) {
		t.Errorf("IncludeChain: got %d certificates", len(ts.Certificates))
	}
	checkRefused(t, post(s, queryType, extended(extension)), queryType, 400, refused, unacceptedExtension)

	s = newServer(t, func(c *Config) { c.AllowExtensions = true })
	ts = verify(t, s, post(s, queryType, extended(extension)))
	if len(ts.Extensions) != 1 || !reflect.DeepEqual(ts.Extensions[0], extension) {
		t.Errorf("AllowExtensions: got %v", ts.Extensions)
	}
	// Only the TSA may mark a timestamp as qualified.
	qualified := pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 3}, Value: []byte{0x30, 0}}
	checkRefused(t, post(s, queryType, extended(extension, qualified)), queryType, 400, refused, unacceptedExtension)
}

func TestRefusedRequests(t *testing.T) {
	const (
		generic      = "Error generating timestamp response"
		version      = "Timestamp request must have version 1"
		weakHash     = "Weak hash algorithm in timestamp request"
		unknownHash  = "Unsupported hash algorithm in timestamp request, use SHA-256, SHA-384 or SHA-512"
		digestLength = "Message digest has incorrect length for specified algorithm"
		badOID       = "Invalid policy OID in timestamp request"
		tooLarge     = "timestamp request is too large"
	)
	valid := query(t, nil)
	sha256OID := []int{2, 16, 840, 1, 101, 3, 4, 2, 1}
	s := newServer(t, nil)
	verify(t, s, post(s, queryType, rawQuery(t, 1, sha256OID...)))
	for _, tc := range []struct {
		name        string
		contentType string
		body        []byte
		message     string
		failure     string // for DER
	}{
		{"garbage", queryType, []byte("x"), generic, badDataFormat},
		{"truncated", queryType, valid[:len(valid)-1], generic, badDataFormat},
		{"trailing data", queryType, append(bytes.Clone(valid), 0), generic, badDataFormat},
		{"JSON sent as DER", queryType, jsonQuery("", ""), generic, badDataFormat},
		{"no digest", queryType, query(t, func(r *timestamp.Request) { r.HashedMessage = nil }), generic, badDataFormat},
		{"short digest", queryType, query(t, func(r *timestamp.Request) { r.HashedMessage = digest[:31] }), digestLength, badDataFormat},
		{"long digest", queryType, query(t, func(r *timestamp.Request) { r.HashedMessage = make([]byte, 33) }), digestLength, badDataFormat},
		{"too large", queryType, append(bytes.Clone(valid), make([]byte, maxBodyBytes)...), generic, badDataFormat},
		{"version 0", queryType, rawQuery(t, 0, sha256OID...), version, badRequest},
		{"version 2", queryType, rawQuery(t, 2, sha256OID...), version, badRequest},
		{"version -1", queryType, rawQuery(t, -1, sha256OID...), version, badRequest},
		{"SHA-1", queryType, query(t, func(r *timestamp.Request) { r.HashAlgorithm, r.HashedMessage = crypto.SHA1, digest[:20] }), weakHash, badAlg},
		{"MD5", queryType, rawQuery(t, 1, 1, 2, 840, 113549, 2, 5), unknownHash, badAlg},
		{"SHA3-256", queryType, rawQuery(t, 1, 2, 16, 840, 1, 101, 3, 4, 2, 8), unknownHash, badAlg},
		{"unknown hash", queryType, rawQuery(t, 1, 1, 2, 3), unknownHash, badAlg},

		{"JSON garbage", jsonType, []byte("x"), generic, ""},
		{"JSON array", jsonType, []byte("[]"), generic, ""},
		{"DER sent as JSON", jsonType, valid, generic, ""},
		{"JSON without fields", jsonType, []byte("{}"), unknownHash, ""},
		{"JSON SHA-1", jsonType, jsonQuery("hashAlgorithm", `"sha1"`), weakHash, ""},
		{"JSON MD5", jsonType, jsonQuery("hashAlgorithm", `"md5"`), unknownHash, ""},
		{"JSON SHA3-256", jsonType, jsonQuery("hashAlgorithm", `"sha3-256"`), unknownHash, ""},
		{"JSON short digest", jsonType, jsonQuery("artifactHash", `"aGVsbG8="`), digestLength, ""},
		{"JSON digest not in base64", jsonType, jsonQuery("artifactHash", `"not*base64*encoded"`), generic, ""},
		{"JSON nonce as a string", jsonType, jsonQuery("nonce", `"x"`), generic, ""},
		{"JSON nonce with a fraction", jsonType, jsonQuery("nonce", `1.5`), generic, ""},
		{"JSON malformed OID", jsonType, jsonQuery("tsaPolicyOID", `"1..2"`), badOID, ""},
		{"JSON long OID", jsonType, jsonQuery("tsaPolicyOID", `"1`+strings.Repeat(".1", 129)+`"`), badOID, ""},
		{"JSON too large", jsonType, jsonQuery("nonce", strings.Repeat("9", 1024)), tooLarge, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkRefused(t, post(s, tc.contentType, tc.body), tc.contentType, 400, tc.message, tc.failure)
		})
	}
}

// Decoding a long decimal nonce is slow, so the size has to be checked first.
func TestJSONSizeIsCheckedBeforeParsing(t *testing.T) {
	s := newServer(t, nil)
	body := jsonQuery("nonce", strings.Repeat("9", maxBodyBytes-200))
	start := time.Now()
	if w := post(s, jsonType, body); w.Code != http.StatusBadRequest {
		t.Errorf("got status %d", w.Code)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Errorf("took %v", elapsed)
	}
}

func TestParsingLimits(t *testing.T) {
	s := newServer(t, nil)
	body := jsonQuery("", "")
	padded := slices.Concat(body, bytes.Repeat([]byte(" "), 1024-len(body)))
	verify(t, s, post(s, jsonType, padded))
	if w := post(s, jsonType, append(padded, ' ')); w.Code != http.StatusBadRequest {
		t.Errorf("JSON, one byte more: got status %d", w.Code)
	}

	// An extension fills the request up to 1 MiB.
	s = newServer(t, func(c *Config) { c.AllowExtensions = true })
	sized := func(size int) []byte {
		filled := func(n int) []byte {
			return query(t, func(r *timestamp.Request) {
				r.ExtraExtensions = []pkix.Extension{{Id: extension.Id, Value: make([]byte, n)}}
			})
		}
		overhead := len(filled(1<<19)) - 1<<19
		return filled(size - overhead)
	}
	largest := sized(1 << 20)
	if len(largest) != 1<<20 {
		t.Fatalf("made a request of %d bytes", len(largest))
	}
	verify(t, s, post(s, queryType, largest))
	if w := post(s, queryType, sized(1<<20+1)); w.Code != http.StatusBadRequest {
		t.Errorf("DER, one byte more: got status %d", w.Code)
	}
}

func TestRouting(t *testing.T) {
	valid := query(t, nil)
	s := newServer(t, nil)
	for _, tc := range []struct {
		name, method, path, contentType string
		body                            []byte
		status                          int
		want                            string // the whole body, or empty not to check it for status 200
	}{
		{"ping", "GET", "/ping", "", nil, 200, "."},
		{"ping in upper case", "GET", "/PING", "", nil, 200, "."},
		{"HEAD ping", "HEAD", "/ping", "", nil, 200, ""},
		{"POST ping", "POST", "/ping", "", nil, 404, `{"code":404,"message":"path /ping was not found"}`},
		{"timestamp", "POST", timestampPath, queryType, valid, 200, ""},
		{"method in lower case", "post", timestampPath, queryType, valid, 200, ""},
		{"unclean path", "POST", "/api//v1/./timestamp/", queryType, valid, 200, ""},
		{"certificate chain", "GET", certChainPath, "", nil, 200, ""},
		{"certificate chain, with a body", "GET", certChainPath, "text/plain", []byte("x"), 200, ""},
		{"unknown path", "GET", "/x", "", nil, 404, `{"code":404,"message":"path /x was not found"}`},
		{"escaped path", "GET", "/api/v1/timestamp%2Fcertchain", "", nil, 404, `{"code":404,"message":"path /api/v1/timestamp%2Fcertchain was not found"}`},
		{"path in upper case", "POST", "/API/v1/timestamp", queryType, valid, 404, `{"code":404,"message":"path /API/v1/timestamp was not found"}`},
		{"GET timestamp", "GET", timestampPath, "", nil, 405, `{"code":405,"message":"method GET is not allowed, but [POST] are"}`},
		{"POST certificate chain", "POST", certChainPath, "", nil, 405, `{"code":405,"message":"method POST is not allowed, but [GET] are"}`},
		{"no body", "POST", timestampPath, queryType, nil, 422, `{"code":602,"message":"request in body is required"}`},
		{"no content type", "POST", timestampPath, "", valid, 415, `{"code":415,"message":"unsupported media type \"application/octet-stream\", only [application/timestamp-query application/json] are allowed"}`},
		{"content type in a parameter", "POST", timestampPath, `multipart/form-data; boundary="application/json"`, valid, 415, `{"code":415,"message":"unsupported media type \"multipart/form-data\", only [application/timestamp-query application/json] are allowed"}`},
		{"any content type", "POST", timestampPath, "*/*", valid, 415, `{"code":415,"message":"unsupported media type \"*/*\", only [application/timestamp-query application/json] are allowed"}`},
		{"malformed content type", "POST", timestampPath, "json", valid, 400, `{"code":400,"message":"parsing Content-Type header from \"json\" failed, because mediatype: malformed: \"json\" has no subtype"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := do(s, tc.method, tc.path, tc.body, "Content-Type", tc.contentType)
			if w.Code != tc.status || w.Body.String() != tc.want && (tc.want != "" || w.Code != 200) {
				t.Errorf("got %d %s, want %d %s", w.Code, w.Body, tc.status, tc.want)
			}
			if got := w.Header().Get("Content-Type"); tc.status >= 400 && got != jsonType {
				t.Errorf("got type %q", got)
			}
			if allow := w.Header().Get("Allow"); (allow != "") != (tc.status == 405) || !strings.Contains(tc.want, allow) {
				t.Errorf("got Allow %q", allow)
			}
		})
	}
}

// The Accept header must not change the response.
func TestAcceptIsIgnored(t *testing.T) {
	s := newServer(t, nil)
	for _, accept := range []string{"", "*/*", "application/json", "application/json, text/plain, */*", "text/html", "x"} {
		if w := do(s, "POST", timestampPath, query(t, nil), "Content-Type", queryType, "Accept", accept); w.Code != http.StatusOK {
			t.Errorf("timestamp, Accept %q: got status %d", accept, w.Code)
		}
		if w := do(s, "GET", certChainPath, nil, "Accept", accept); w.Code != http.StatusOK {
			t.Errorf("certificate chain, Accept %q: got status %d", accept, w.Code)
		}
	}
}

// countingReader is a body of 16 MiB that knows how much of it was read.
type countingReader struct{ read int }

func (r *countingReader) Read(p []byte) (int, error) {
	if r.read >= 16<<20 {
		return 0, io.EOF
	}
	r.read += len(p)
	return len(p), nil
}

// Requests with a chunked body don't include its length.
func TestBodyOfUnknownLength(t *testing.T) {
	s := newServer(t, nil)
	send := func(body io.Reader) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", timestampPath, io.NopCloser(body))
		r.ContentLength = -1
		r.Header.Set("Content-Type", queryType)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	verify(t, s, send(iotest.OneByteReader(bytes.NewReader(query(t, nil)))))
	if w := send(strings.NewReader("")); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("empty body: got status %d", w.Code)
	}
	if w := send(strings.NewReader("x")); w.Code != http.StatusBadRequest {
		t.Errorf("one byte: got status %d", w.Code)
	}
	large := &countingReader{}
	if w := send(large); w.Code != http.StatusBadRequest || large.read > 1<<20+1<<16 {
		t.Errorf("large body: got status %d after %d bytes", w.Code, large.read)
	}
	if w := send(io.MultiReader(bytes.NewReader(query(t, nil)), iotest.ErrReader(errors.New("reset")))); w.Code != http.StatusBadRequest {
		t.Errorf("failed read: got status %d", w.Code)
	}
}

func TestSerialNumbersAreUnique(t *testing.T) {
	s := newServer(t, nil)
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		seen = map[string]bool{}
		body = query(t, nil)
	)
	for range 100 {
		wg.Go(func() {
			ts, err := timestamp.ParseResponse(post(s, queryType, body).Body.Bytes())
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			seen[ts.SerialNumber.String()] = true
		})
	}
	wg.Wait()
	if len(seen) != 100 {
		t.Errorf("got %d serial numbers for 100 timestamps", len(seen))
	}
}

// The server doesn't start with an expired chain, so this test changes the dates
// after it has started.
func TestCertChainOutsideValidity(t *testing.T) {
	expired := func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Second) }
	for name, tc := range map[string]struct {
		index int
		edit  func(*x509.Certificate)
	}{
		"expired leaf": {0, expired}, "expired intermediate": {1, expired}, "expired root": {2, expired},
		"leaf not yet valid": {0, func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Minute) }},
	} {
		s := newServer(t, nil)
		tc.edit(s.CertChain[tc.index])
		t.Run(name, func(t *testing.T) {
			checkRefused(t, post(s, queryType, query(t, nil)), queryType, 500, "Error generating timestamp response", systemFailure)
			checkRefused(t, post(s, jsonType, jsonQuery("", "")), jsonType, 500, "Error generating timestamp response", "")
		})
	}
}

// failingSigner is a key in a KMS that can't be reached.
type failingSigner struct{ crypto.Signer }

func (failingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("KMS is down")
}

// captureLogs returns a function that decodes what was logged since the call.
func captureLogs(t *testing.T) func() []map[string]any {
	var buf bytes.Buffer
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	return func() (entries []map[string]any) {
		for d := json.NewDecoder(&buf); ; {
			var entry map[string]any
			if err := d.Decode(&entry); err == io.EOF {
				return entries
			} else if err != nil {
				t.Fatal(err)
			}
			entries = append(entries, entry)
		}
	}
}

// If signing fails, the cause goes to the log but not to the client.
func TestSignerFailure(t *testing.T) {
	s := newServer(t, func(c *Config) { c.Signer = failingSigner{testcert.ECDSA(t)} })
	logs := captureLogs(t)
	checkRefused(t, post(s, queryType, query(t, nil)), queryType, 500, "Error generating timestamp response", systemFailure)
	if entries := logs(); len(entries) != 1 || entries[0]["level"] != "ERROR" || !strings.Contains(entries[0]["error"].(string), "KMS is down") {
		t.Errorf("got log %v", entries)
	}
}

func TestLogs(t *testing.T) {
	s := newServer(t, nil)
	logs := captureLogs(t)
	do(s, "GET", pingPath, nil, "User-Agent", "test")
	post(s, queryType, query(t, func(r *timestamp.Request) { r.TSAPolicyOID = customOID }))
	entries := logs()
	if len(entries) != 2 {
		t.Fatalf("got %v", entries)
	}
	for i, want := range []map[string]any{
		{"level": "DEBUG", "msg": "request", "method": "GET", "path": pingPath, "status": 200.0, "remote": "192.0.2.1:1234", "userAgent": "test"},
		{"level": "WARN", "msg": "request", "method": "POST", "path": timestampPath, "status": 400.0, "error": verification.ErrUnacceptedPolicy.Error()},
	} {
		for k, v := range want {
			if entries[i][k] != v {
				t.Errorf("entry %d: got %s %v, want %v", i, k, entries[i][k], v)
			}
		}
	}
	if err, ok := entries[0]["error"]; ok {
		t.Errorf("entry 0: got error %v", err)
	}
}

// Metric labels must not take values that clients choose.
func TestMetricLabels(t *testing.T) {
	for _, tc := range []struct{ method, path, wantMethod, wantPath, code string }{
		{"GET", "/ping", "GET", "/ping", "200"},
		{"POST", "/api/v1/timestamp", "POST", "/api/v1/timestamp", "422"},
		{"GET", "/api/v1/timestamp/certchain", "GET", "/api/v1/timestamp/certchain", "200"},
		{"GET", "/invalid/route", "GET", "unrecognized", "404"},
		{"GET", "/api/v1/timestamp/extra", "GET", "unrecognized", "404"},
		{"POST", "/api/v1/timestamp/", "POST", "unrecognized", "422"},
		{"CUSTOM_METHOD", "/api/v1/timestamp", "unrecognized", "/api/v1/timestamp", "405"},
	} {
		s := newServer(t, nil)
		do(s, tc.method, tc.path, nil)
		w := httptest.NewRecorder()
		s.Metrics().ServeHTTP(w, nil)
		want := fmt.Sprintf("timestamp_authority_http_requests_total{code=%q,method=%q,path=%q} 1\n", tc.code, tc.wantMethod, tc.wantPath)
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s %s: want %s in\n%s", tc.method, tc.path, want, w.Body)
		}
	}
}

func TestExpiryMetricUsesFirstToExpire(t *testing.T) {
	root := testcert.CA(t, "root", testcert.ECDSA(t))
	intermediate := testcert.Intermediate(t, root, testcert.ECDSA(t), func(c *x509.Certificate) { c.NotAfter = time.Now().Add(6 * time.Hour) })
	s := newServer(t, func(c *Config) {
		c.CertChain = []*x509.Certificate{testcert.TSA(t, intermediate, c.Signer), intermediate.Cert, root.Cert}
	})
	w := httptest.NewRecorder()
	s.Metrics().ServeHTTP(w, nil)
	if !strings.Contains(w.Body.String(), "timestamp_authority_certificate_valid_days_remaining 0.24") {
		t.Errorf("got\n%s", w.Body)
	}
}

func TestCertChain(t *testing.T) {
	s := newServer(t, nil)
	w := do(s, "GET", certChainPath, nil)
	if got := w.Header().Get("Content-Type"); got != "application/pem-certificate-chain" {
		t.Errorf("got content type %q", got)
	}
	if got := w.Header().Get("Cache-Control"); got != "max-age=86400, immutable" {
		t.Errorf("got Cache-Control %q", got)
	}
	var chain []*x509.Certificate
	for block, rest := pem.Decode(w.Body.Bytes()); block != nil; block, rest = pem.Decode(rest) {
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, cert)
	}
	if err := tsx509.VerifyCertChain(chain, s.Signer, true); err != nil || len(chain) != 3 {
		t.Errorf("got %d certificates: %v", len(chain), err)
	}
}

func TestHEADHasNoBody(t *testing.T) {
	w := do(newServer(t, nil), "HEAD", certChainPath, nil)
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET" || w.Body.Len() > 0 {
		t.Errorf("got %d %v %s", w.Code, w.Header(), w.Body)
	}
}

func TestPingOnly(t *testing.T) {
	s := newServer(t, func(c *Config) { c.PingOnly = true })
	if w := do(s, "GET", pingPath, nil); w.Code != http.StatusOK || w.Body.String() != "." {
		t.Errorf("ping: got %d %s", w.Code, w.Body)
	}
	for method, path := range map[string]string{"GET": certChainPath, "POST": timestampPath} {
		if w := do(s, method, path, nil); w.Code != http.StatusNotFound || w.Body.String() != "http server supports only the /ping entrypoint" || w.Header().Get("Content-Type") != "text/plain" {
			t.Errorf("%s %s without TLS: got %d %v %s", method, path, w.Code, w.Header(), w.Body)
		}
	}
	r := httptest.NewRequest("GET", certChainPath, nil)
	r.TLS = &tls.ConnectionState{}
	w := httptest.NewRecorder()
	if s.ServeHTTP(w, r); w.Code != http.StatusOK {
		t.Errorf("with TLS: got status %d", w.Code)
	}
}

func TestCORS(t *testing.T) {
	s := newServer(t, nil)
	for method, path := range map[string]string{"GET": certChainPath, "POST": timestampPath} {
		if w := do(s, method, path, nil); w.Header().Get("Access-Control-Allow-Origin") != "*" {
			t.Errorf("%s: got headers %v", method, w.Header())
		}
	}
	w := do(s, "OPTIONS", timestampPath, nil, "Origin", "https://example.com",
		"Access-Control-Request-Method", "POST", "Access-Control-Request-Headers", "content-type")
	if w.Code != http.StatusNoContent || w.Body.Len() > 0 {
		t.Errorf("preflight: got %d %s", w.Code, w.Body)
	}
	for name, want := range map[string]string{
		"Access-Control-Allow-Origin":  "*",
		"Access-Control-Allow-Methods": "GET, HEAD, OPTIONS, POST",
		"Access-Control-Allow-Headers": "Accept, Content-Type, X-Requested-With",
	} {
		if got := w.Header().Get(name); got != want {
			t.Errorf("preflight: got %s %q, want %q", name, got, want)
		}
	}
	if w := do(s, "OPTIONS", timestampPath, nil); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("OPTIONS that isn't a preflight: got status %d", w.Code)
	}
}

func TestNewRejects(t *testing.T) {
	key, pqKey := testcert.ECDSA(t), testcert.MLDSA(t)
	chain, pqChain := testcert.Chain(t, key), testcert.Chain(t, pqKey)
	root := testcert.CA(t, "root", testcert.ECDSA(t))
	unrestricted := testcert.Intermediate(t, root, testcert.ECDSA(t), func(c *x509.Certificate) { c.ExtKeyUsage = nil })
	expired := func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) }
	notYetValid := func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Minute) }
	// withUnused returns a chain with another intermediate that the leaf doesn't need.
	withUnused := func(edit func(*x509.Certificate)) []*x509.Certificate {
		unused := testcert.Intermediate(t, root, testcert.ECDSA(t), edit)
		return []*x509.Certificate{chain[0], chain[1], unused.Cert, chain[2]}
	}
	// long is a chain with two intermediates, followed by an unrelated CA. pick
	// returns the certificates at the given positions.
	inner := testcert.Intermediate(t, root, testcert.ECDSA(t))
	outer := testcert.Intermediate(t, inner, testcert.ECDSA(t))
	long := []*x509.Certificate{testcert.TSA(t, outer, key), outer.Cert, inner.Cert, root.Cert, chain[1]}
	pick := func(positions ...int) (certs []*x509.Certificate) {
		for _, i := range positions {
			certs = append(certs, long[i])
		}
		return certs
	}
	if _, err := New(Config{Signer: key, CertChain: pick(0, 1, 2, 3)}); err != nil {
		t.Errorf("two intermediates: got error %v", err)
	}
	// configFor returns a config with a valid chain for key.
	configFor := func(key crypto.Signer) Config { return Config{Signer: key, CertChain: testcert.Chain(t, key)} }
	p224, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, ed25519Key, _ := ed25519.GenerateKey(rand.Reader)
	const wantKey = "must be ECDSA with P-384 or P-521, or ML-DSA"
	for name, tc := range map[string]struct {
		config  Config
		wantErr string
	}{
		"ECDSA P-224": {configFor(p224), wantKey},
		"ECDSA P-256": {configFor(p256), wantKey},
		"RSA":         {configFor(rsaKey), wantKey},
		"Ed25519":     {configFor(ed25519Key), wantKey},

		"intermediates swapped":      {Config{Signer: key, CertChain: pick(0, 2, 1, 3)}, "certificate 1 in the chain isn't signed by the next one"},
		"intermediate twice":         {Config{Signer: key, CertChain: pick(0, 1, 1, 2, 3)}, "certificate 2 in the chain isn't signed by the next one"},
		"unrelated CA in the middle": {Config{Signer: key, CertChain: pick(0, 1, 2, 4, 3)}, "certificate 3 in the chain isn't signed by the next one"},

		"another key":               {Config{Signer: testcert.ECDSA(t), CertChain: chain}, "public keys are not equal"},
		"no signer":                 {Config{CertChain: chain}, "signer must not be nil"},
		"no chain":                  {Config{Signer: key}, "must contain a leaf certificate"},
		"root first":                {Config{Signer: key, CertChain: []*x509.Certificate{chain[2], chain[1], chain[0]}}, "x509: "},
		"unrestricted intermediate": {Config{Signer: key, CertChain: []*x509.Certificate{testcert.TSA(t, unrestricted, key), unrestricted.Cert, root.Cert}}, "must have extended key usage timestamping"},
		"post-quantum default":      {Config{Signer: key, CertChain: chain, DefaultPolicy: tsx509.PolicyOIDPQC}, "not for this type of key"},
		"post-quantum accepted":     {Config{Signer: key, CertChain: chain, AcceptedPolicies: []asn1.ObjectIdentifier{customOID, tsx509.PolicyOIDPQC}}, "not for this type of key"},
		"ML-DSA, classical default": {Config{Signer: pqKey, CertChain: pqChain, DefaultPolicy: tsx509.PolicyOID}, "not for this type of key"},
		"malformed default":         {Config{Signer: key, CertChain: chain, DefaultPolicy: asn1.ObjectIdentifier{5, 1}}, `policy "5.1" isn't`},
		"malformed accepted":        {Config{Signer: key, CertChain: chain, AcceptedPolicies: []asn1.ObjectIdentifier{{1, 40}}}, `policy "1.40" isn't`},
		"malformed default, others accepted": {
			Config{Signer: key, CertChain: chain, DefaultPolicy: asn1.ObjectIdentifier{5, 1}, AcceptedPolicies: []asn1.ObjectIdentifier{customOID}}, `policy "5.1" isn't`,
		},
		"empty default": {Config{Signer: key, CertChain: chain, DefaultPolicy: asn1.ObjectIdentifier{}}, `policy "" isn't`},
		// Go can write this OID but not read it.
		"number too large": {Config{Signer: key, CertChain: chain, DefaultPolicy: asn1.ObjectIdentifier{2, math.MaxInt32}}, `policy "2.2147483647" isn't`},
		// Go leaves out the negative number, so this would turn into 1.2.
		"negative number":          {Config{Signer: key, CertChain: chain, DefaultPolicy: asn1.ObjectIdentifier{1, 2, -3}}, `policy "1.2.-3" isn't`},
		"expired":                  {Config{Signer: key, CertChain: testcert.Chain(t, key, expired)}, "expired or is not yet valid"},
		"not yet valid":            {Config{Signer: key, CertChain: testcert.Chain(t, key, notYetValid)}, "expired or is not yet valid"},
		"unused one expired":       {Config{Signer: key, CertChain: withUnused(expired)}, "is only valid from"},
		"unused one not yet valid": {Config{Signer: key, CertChain: withUnused(notYetValid)}, "is only valid from"},
		"SHA-1":                    {Config{Signer: key, CertChain: chain, Hash: crypto.SHA1}, "can't sign with SHA-1"},
		"SHA3-256":                 {Config{Signer: key, CertChain: chain, Hash: crypto.SHA3_256}, "can't sign with SHA3-256"},
		"ML-DSA with SHA-256":      {Config{Signer: pqKey, CertChain: pqChain, Hash: crypto.SHA256}, "require SHA-512"},
	} {
		if _, err := New(tc.config); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: got error %v, want %q", name, err, tc.wantErr)
		}
	}
}
