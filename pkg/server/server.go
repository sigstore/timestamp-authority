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

// Package server implements the timestamp authority's HTTP API.
package server

import (
	"cmp"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/digitorus/timestamp"

	"github.com/sigstore/timestamp-authority/v3/internal/metrics"
	tsx509 "github.com/sigstore/timestamp-authority/v3/pkg/x509"
)

const (
	pingPath      = "/ping"
	timestampPath = "/api/v1/timestamp"
	certChainPath = "/api/v1/timestamp/certchain"

	jsonType  = "application/json"
	queryType = "application/timestamp-query"
	replyType = "application/timestamp-reply"

	maxBodyBytes = 1 << 20
)

// Config describes a timestamp authority. Only Signer and CertChain are required.
type Config struct {
	// Signer holds the timestamping key, for example from a file or a KMS. The
	// key must be ECDSA with P-384 or P-521, or ML-DSA.
	Signer crypto.Signer
	// CertChain is the certificate chain for Signer, from the leaf to the root.
	CertChain []*x509.Certificate
	// Hash is the hash algorithm for signing timestamps: SHA-256, SHA-384 or
	// SHA-512. The default is SHA-512 for ML-DSA keys, which don't work with the
	// others, and SHA-256 for ECDSA keys.
	Hash crypto.Hash

	// DefaultPolicy is the policy for requests that don't ask for one. If it
	// isn't set, the server uses Sigstore's policy for the type of key.
	DefaultPolicy asn1.ObjectIdentifier
	// AcceptedPolicies are the policies that a request can ask for. The default
	// is only DefaultPolicy.
	AcceptedPolicies []asn1.ObjectIdentifier

	// IncludeChain sends the rest of the chain with the leaf certificate, when
	// the request asks for certificates.
	IncludeChain bool
	// AllowExtensions copies extensions from the request into the timestamp.
	AllowExtensions bool
	// Created makes the server respond with HTTP 201 instead of 200.
	Created bool
	// PingOnly allows only the ping endpoint over plain HTTP.
	PingOnly bool
}

// Server is an [http.Handler] for the timestamp API.
type Server struct {
	Config
	metrics      *metrics.Metrics
	certChainPEM []byte
}

var errKeyType = errors.New("the timestamping key must be ECDSA with P-384 or P-521, or ML-DSA")

// New returns a server for config, or an error if config isn't valid. It doesn't
// try out the signer, so a broken one only shows up when a request arrives.
func New(config Config) (*Server, error) {
	if err := tsx509.VerifyCertChain(config.CertChain, config.Signer, true); err != nil {
		return nil, fmt.Errorf("verifying the certificate chain: %w", err)
	}
	// VerifyCertChain ignores the dates of certificates that it doesn't need to
	// get from the leaf to the root.
	if err := checkDates(config.CertChain, time.Now()); err != nil {
		return nil, err
	}
	// VerifyCertChain doesn't look at the order either, but clients expect it, and
	// signing fails without it if IncludeChain is set.
	for i, cert := range config.CertChain[:len(config.CertChain)-1] {
		if err := cert.CheckSignatureFrom(config.CertChain[i+1]); err != nil {
			return nil, fmt.Errorf("certificate %d in the chain isn't signed by the next one: %w", i+1, err)
		}
	}
	hash, policy := crypto.SHA256, tsx509.PolicyOID
	isMLDSA := false
	switch key := config.Signer.Public().(type) {
	case *ecdsa.PublicKey:
		if key.Curve != elliptic.P384() && key.Curve != elliptic.P521() {
			return nil, errKeyType
		}
	case *mldsa.PublicKey:
		isMLDSA = true
		hash, policy = crypto.SHA512, tsx509.PolicyOIDPQC
	default:
		return nil, errKeyType
	}
	switch config.Hash {
	case 0:
		config.Hash = hash
	case crypto.SHA256, crypto.SHA384, crypto.SHA512:
	default:
		return nil, fmt.Errorf("can't sign with %v, only with SHA-256, SHA-384 or SHA-512", config.Hash)
	}
	if isMLDSA && config.Hash != crypto.SHA512 {
		return nil, errors.New("ML-DSA keys require SHA-512")
	}
	if config.DefaultPolicy == nil {
		config.DefaultPolicy = policy
	}
	if config.AcceptedPolicies == nil {
		config.AcceptedPolicies = []asn1.ObjectIdentifier{config.DefaultPolicy}
	}
	policies := config.AcceptedPolicies
	if !slices.ContainsFunc(policies, config.DefaultPolicy.Equal) {
		policies = append(slices.Clone(policies), config.DefaultPolicy)
	}
	for _, oid := range policies {
		if !oid.Equal(policy) && (oid.Equal(tsx509.PolicyOID) || oid.Equal(tsx509.PolicyOIDPQC)) {
			return nil, fmt.Errorf("policy %s is not for this type of key", oid)
		}
		// Go can't encode every OID, or read back everything that it encodes.
		var decoded asn1.ObjectIdentifier
		der, err := asn1.Marshal(oid)
		if err == nil {
			_, err = asn1.Unmarshal(der, &decoded)
		}
		if err != nil || !decoded.Equal(oid) {
			return nil, fmt.Errorf("policy %q isn't an OID that Go clients can read", oid)
		}
	}

	s := &Server{Config: config}
	expiry := config.CertChain[0].NotAfter
	for _, cert := range config.CertChain {
		s.certChainPEM = append(s.certChainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
		if cert.NotAfter.Before(expiry) {
			expiry = cert.NotAfter
		}
	}
	s.metrics = metrics.New(expiry)
	return s, nil
}

// apiError describes a failed request. The message goes to the client, and the
// cause only to the log.
type apiError struct {
	status  int
	message string
	cause   error
	code    int                   // code in a JSON response, if it differs from status
	failure timestamp.FailureInfo // code in a DER response
	der     bool                  // respond in DER instead of JSON
}

func (e *apiError) Error() string {
	if e.cause != nil && e.cause.Error() != e.message {
		return fmt.Sprintf("%s: %v", e.message, e.cause)
	}
	return e.message
}

// Metrics returns the handler for the Prometheus endpoint.
func (s *Server) Metrics() http.Handler { return s.metrics }

// ServeHTTP handles a request, then writes a log entry and updates the metrics.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rec := &recorder{ResponseWriter: w, status: http.StatusOK}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)

	apiErr := s.serve(rec, r)
	if apiErr != nil {
		writeError(rec, r, apiErr)
	}

	elapsed := time.Since(start)
	s.metrics.Observe(known(r.URL.Path, pingPath, timestampPath, certChainPath),
		known(r.Method, http.MethodGet, http.MethodPost, http.MethodHead, http.MethodOptions), rec.status, elapsed)
	level := slog.LevelDebug
	attrs := []slog.Attr{
		slog.String("method", r.Method), slog.String("path", r.URL.Path), slog.Int("status", rec.status),
		slog.Duration("elapsed", elapsed), slog.String("remote", r.RemoteAddr), slog.String("userAgent", r.UserAgent()),
	}
	if apiErr != nil {
		level = slog.LevelWarn
		if rec.status >= http.StatusInternalServerError {
			level = slog.LevelError
		}
		attrs = append(attrs, slog.String("error", apiErr.Error()))
	}
	slog.LogAttrs(r.Context(), level, "request", attrs...)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) *apiError {
	if cors(w, r) {
		return nil
	}
	isPing := strings.EqualFold(r.URL.Path, pingPath)
	if s.PingOnly && r.TLS == nil && !isPing {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "http server supports only the "+pingPath+" entrypoint") //nolint:errcheck
		return nil
	}
	if isPing && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		return write(w, "text/plain", []byte("."))
	}

	switch p := r.URL.EscapedPath(); path.Clean(p) {
	case timestampPath:
		if err := allow(w, r, http.MethodPost); err != nil {
			return err
		}
		return s.serveTimestamp(w, r)
	case certChainPath:
		if err := allow(w, r, http.MethodGet); err != nil {
			return err
		}
		w.Header().Set("Cache-Control", "max-age=86400, immutable")
		return write(w, "application/pem-certificate-chain", s.certChainPEM)
	default:
		return &apiError{status: http.StatusNotFound, message: fmt.Sprintf("path %s was not found", p)}
	}
}

func allow(w http.ResponseWriter, r *http.Request, method string) *apiError {
	if strings.EqualFold(r.Method, method) {
		return nil
	}
	w.Header().Set("Allow", method)
	return &apiError{
		status:  http.StatusMethodNotAllowed,
		message: fmt.Sprintf("method %s is not allowed, but [%s] are", r.Method, method),
	}
}

// cors adds the headers that let web pages on any site call the API. It returns
// true for a preflight request, which needs no further response.
func cors(w http.ResponseWriter, r *http.Request) bool {
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", "*")
	if r.Method != http.MethodOptions || r.Header.Get("Access-Control-Request-Method") == "" {
		return false
	}
	h.Set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS, POST")
	h.Set("Access-Control-Allow-Headers", "Accept, Content-Type, X-Requested-With")
	w.WriteHeader(http.StatusNoContent)
	return true
}

func write(w http.ResponseWriter, contentType string, body []byte) *apiError {
	w.Header().Set("Content-Type", contentType)
	w.Write(body) //nolint:errcheck // fails only if the client is gone
	return nil
}

func writeError(w http.ResponseWriter, r *http.Request, e *apiError) {
	contentType := jsonType
	body, _ := json.Marshal(struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}{cmp.Or(e.code, e.status), e.message})
	if e.der {
		contentType, body = replyType, rejection(e.failure, e.message)
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(e.status)
	if r.Method != http.MethodHead {
		w.Write(body) //nolint:errcheck // fails only if the client is gone
	}
}

// known returns value if it is in values, and "unrecognized" otherwise. Without
// this, clients could create an unlimited number of metrics.
func known(value string, values ...string) string {
	if slices.Contains(values, value) {
		return value
	}
	return "unrecognized"
}

// recorder keeps the status code of a response for the log and the metrics.
type recorder struct {
	http.ResponseWriter
	status int
}

func (r *recorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}
