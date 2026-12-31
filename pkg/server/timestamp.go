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
	"bufio"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/digitorus/timestamp"

	"github.com/sigstore/timestamp-authority/v3/internal/input"
	"github.com/sigstore/timestamp-authority/v3/pkg/verification"
)

// Error messages for clients.
const (
	msgFailed       = "Error generating timestamp response"
	msgBadOID       = "Invalid policy OID in timestamp request"
	msgTooLarge     = "timestamp request is too large"
	msgVersion      = "Timestamp request must have version 1"
	msgWeakHash     = "Weak hash algorithm in timestamp request"
	msgUnknownHash  = "Unsupported hash algorithm in timestamp request, use SHA-256, SHA-384 or SHA-512"
	msgDigestLength = "Message digest has incorrect length for specified algorithm"
)

// maxJSONBytes is the size limit for JSON requests. Parsing a long decimal nonce
// is slow, because the time grows with the square of its length. DER requests
// have a binary nonce, so they can be as large as maxBodyBytes.
const maxJSONBytes = 1024

// qcStatements is the extension that marks a timestamp as qualified (RFC 3739).
// Only the TSA can make that claim, so requests with this extension are refused.
var qcStatements = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 3}

// serveTimestamp handles a timestamp request in DER or JSON.
func (s *Server) serveTimestamp(w http.ResponseWriter, r *http.Request) *apiError {
	h := w.Header()
	h.Set("Expires", time.Unix(0, 0).UTC().Format(http.TimeFormat))
	h.Set("Cache-Control", "no-cache, no-store, no-transform, must-revalidate, private, max-age=0")
	h.Set("Pragma", "no-cache")
	h.Set("X-Accel-Expires", "0")

	if !hasBody(r) {
		return &apiError{status: http.StatusUnprocessableEntity, code: 602, message: "request in body is required"}
	}
	mediaType, apiErr := contentType(r)
	if apiErr != nil {
		return apiErr
	}
	parse := parseDER
	if mediaType == jsonType {
		parse = parseJSON
	}
	resp, apiErr := s.timestamp(r.Body, parse)
	if apiErr != nil {
		apiErr.der = mediaType == queryType
		return apiErr
	}
	h.Set("Content-Type", replyType)
	if s.Created {
		w.WriteHeader(http.StatusCreated)
	}
	w.Write(resp) //nolint:errcheck // fails only if the client is gone
	return nil
}

// timestamp reads a request and returns the signed response.
func (s *Server) timestamp(body io.Reader, parse func([]byte) (*timestamp.Request, error)) ([]byte, *apiError) {
	raw, err := io.ReadAll(body)
	if err != nil {
		return nil, refuse(err)
	}
	req, err := parse(raw)
	if err != nil {
		return nil, refuse(err)
	}
	if err := s.check(req); err != nil {
		return nil, refuse(err)
	}
	resp, err := s.sign(req)
	if err != nil {
		return nil, &apiError{status: http.StatusInternalServerError, message: msgFailed, failure: timestamp.SystemFailure, cause: err}
	}
	return resp, nil
}

var (
	errVersion  = errors.New("unsupported request version")
	errTooLarge = fmt.Errorf("JSON request exceeds %d bytes", maxJSONBytes)
)

// errUnknownHash is the error from [timestamp.ParseRequest] for a hash
// algorithm it doesn't know.
const errUnknownHash = timestamp.ParseError("Time-Stamp request uses unknown hash function")

func parseDER(body []byte) (*timestamp.Request, error) {
	// timestamp.ParseRequest doesn't check the version.
	var start struct{ Version int }
	if _, err := asn1.Unmarshal(body, &start); err != nil {
		return nil, err
	}
	if start.Version != 1 {
		return nil, fmt.Errorf("%w %d", errVersion, start.Version)
	}
	return timestamp.ParseRequest(body)
}

func parseJSON(body []byte) (*timestamp.Request, error) {
	if len(body) > maxJSONBytes {
		return nil, errTooLarge
	}
	var in struct {
		ArtifactHash  string   `json:"artifactHash"`
		Certificates  bool     `json:"certificates"`
		HashAlgorithm string   `json:"hashAlgorithm"`
		Nonce         *big.Int `json:"nonce"`
		TSAPolicyOID  string   `json:"tsaPolicyOID"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, err
	}
	req := &timestamp.Request{Certificates: in.Certificates, Nonce: in.Nonce}
	var err error
	if req.HashAlgorithm, err = input.ParseHash(in.HashAlgorithm); err != nil {
		return nil, err
	}
	if in.TSAPolicyOID != "" {
		if req.TSAPolicyOID, err = input.ParseOID(in.TSAPolicyOID); err != nil {
			return nil, err
		}
	}
	req.HashedMessage, err = base64.StdEncoding.DecodeString(in.ArtifactHash)
	return req, err
}

// check returns an error if the server shouldn't sign req.
func (s *Server) check(req *timestamp.Request) error {
	if err := verification.VerifyRequest(req); err != nil {
		return err
	}
	if len(req.TSAPolicyOID) > 0 && !slices.ContainsFunc(s.AcceptedPolicies, req.TSAPolicyOID.Equal) {
		return verification.ErrUnacceptedPolicy
	}
	for _, ext := range req.Extensions {
		if !s.AllowExtensions || ext.Id.Equal(qcStatements) {
			return verification.ErrUnacceptedExtension
		}
	}
	return nil
}

func (s *Server) sign(req *timestamp.Request) ([]byte, error) {
	now := time.Now().UTC() // RFC 3161 requires UTC
	if err := checkDates(s.CertChain, now); err != nil {
		return nil, err
	}
	ts := timestamp.Timestamp{
		HashAlgorithm:     req.HashAlgorithm,
		HashedMessage:     req.HashedMessage,
		Time:              now,
		Accuracy:          time.Second,
		Nonce:             req.Nonce,
		Policy:            req.TSAPolicyOID,
		AddTSACertificate: req.Certificates,
		ExtraExtensions:   req.Extensions,
	}
	if len(ts.Policy) == 0 {
		ts.Policy = s.DefaultPolicy
	}
	if s.IncludeChain {
		ts.Certificates = s.CertChain[1:]
	}
	return ts.CreateResponseWithOpts(s.CertChain[0], s.Signer, s.Hash)
}

// checkDates returns an error if a certificate in chain is expired or not valid
// yet at time t.
func checkDates(chain []*x509.Certificate, t time.Time) error {
	for _, cert := range chain {
		if t.Before(cert.NotBefore) || t.After(cert.NotAfter) {
			return fmt.Errorf("certificate %q is only valid from %s to %s", cert.Subject,
				cert.NotBefore.Format(time.RFC3339), cert.NotAfter.Format(time.RFC3339))
		}
	}
	return nil
}

// refuse turns err into the error response for the client.
func refuse(err error) *apiError {
	e := &apiError{status: http.StatusBadRequest, message: msgFailed, failure: timestamp.BadDataFormat, cause: err}
	switch {
	case errors.Is(err, errVersion):
		e.message, e.failure = msgVersion, timestamp.BadRequest
	case errors.Is(err, input.ErrBadOID):
		e.message = msgBadOID
	case errors.Is(err, errTooLarge):
		e.message = msgTooLarge
	case errors.Is(err, verification.ErrWeakHashAlg):
		e.message, e.failure = msgWeakHash, timestamp.BadAlgorithm
	case errors.Is(err, verification.ErrUnsupportedHashAlg), errors.Is(err, errUnknownHash):
		e.message, e.failure = msgUnknownHash, timestamp.BadAlgorithm
	case errors.Is(err, verification.ErrInconsistentDigestLength):
		e.message = msgDigestLength
	case errors.Is(err, verification.ErrUnacceptedPolicy):
		e.message, e.failure = err.Error(), timestamp.UnacceptedPolicy
	case errors.Is(err, verification.ErrUnacceptedExtension):
		e.message, e.failure = err.Error(), timestamp.UnacceptedExtension
	}
	return e
}

// rejection returns an RFC 3161 response that says why a request was refused
// (section 2.4.2). [timestamp.CreateErrorResponse] can't be used for this. It
// has no way to add a message, and it encodes some failure codes incorrectly.
func rejection(failure timestamp.FailureInfo, reason string) []byte {
	// A failure code is a bit string in which only the bit at that position is
	// set. DER doesn't allow zeros after it.
	bits := make([]byte, failure/8+1)
	bits[failure/8] = 0x80 >> (failure % 8)

	type statusInfo struct {
		Status   timestamp.Status
		Text     []asn1.RawValue
		FailInfo asn1.BitString
	}
	der, _ := asn1.Marshal(struct{ Status statusInfo }{statusInfo{
		Status:   timestamp.Rejection,
		Text:     []asn1.RawValue{{Tag: asn1.TagUTF8String, Bytes: []byte(reason)}},
		FailInfo: asn1.BitString{Bytes: bits, BitLength: int(failure) + 1},
	}})
	return der
}

// hasBody reports whether r has a body. If the length isn't known, it has to
// look at the first byte to find out.
func hasBody(r *http.Request) bool {
	if r.ContentLength >= 0 {
		return r.ContentLength > 0
	}
	body := bufio.NewReader(r.Body)
	r.Body = io.NopCloser(body)
	_, err := body.Peek(1)
	return err != io.EOF
}

// contentType returns the media type of a timestamp request, or an error if the
// server doesn't support it.
func contentType(r *http.Request) (string, *apiError) {
	header := r.Header.Get("Content-Type")
	if header == "" {
		header = "application/octet-stream"
	}
	mediaType, _, err := mime.ParseMediaType(header)
	if err == nil && !strings.Contains(mediaType, "/") {
		err = fmt.Errorf("mediatype: malformed: %q has no subtype", header)
	}
	if err != nil {
		return "", &apiError{
			status:  http.StatusBadRequest,
			message: fmt.Sprintf("parsing Content-Type header from %q failed, because %v", header, err),
		}
	}
	if mediaType != queryType && mediaType != jsonType {
		return "", &apiError{
			status:  http.StatusUnsupportedMediaType,
			message: fmt.Sprintf("unsupported media type %q, only [%s %s] are allowed", mediaType, queryType, jsonType),
		}
	}
	return mediaType, nil
}
