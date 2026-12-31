//
// Copyright 2022 The Sigstore Authors.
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

package verification

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"

	"github.com/sigstore/timestamp-authority/v3/internal/testcert"
	tsx509 "github.com/sigstore/timestamp-authority/v3/pkg/x509"
)

const message = "TestRequest"

// respond returns a timestamp response for message. Edits change what is signed.
func respond(t *testing.T, leaf *x509.Certificate, key crypto.Signer, signerHash crypto.Hash, edits ...func(*timestamp.Timestamp)) []byte {
	t.Helper()
	digest := sha256.Sum256([]byte(message))
	ts := timestamp.Timestamp{
		HashAlgorithm:     crypto.SHA256,
		HashedMessage:     digest[:],
		Time:              time.Now(),
		Policy:            tsx509.PolicyOID,
		AddTSACertificate: true,
	}
	for _, edit := range edits {
		edit(&ts)
	}
	resp, err := ts.CreateResponseWithOpts(leaf, key, signerHash)
	if err != nil {
		t.Fatalf("failed to create timestamp response: %v", err)
	}
	return resp
}

// respondRaw returns a timestamp response for a digest and adds extra
// certificates before the signer's. It doesn't use the timestamp library, which
// refuses SHA-1 digests and certificates that aren't from the signer's chain.
func respondRaw(t *testing.T, leaf *x509.Certificate, key crypto.Signer, hash asn1.ObjectIdentifier, digest []byte, extra ...*x509.Certificate) []byte {
	t.Helper()
	type imprint struct {
		Hash   pkix.AlgorithmIdentifier
		Digest []byte
	}
	info, err := asn1.Marshal(struct {
		Version int
		Policy  asn1.ObjectIdentifier
		Imprint imprint
		Serial  int
		Time    time.Time `asn1:"generalized"`
	}{1, tsx509.PolicyOID, imprint{pkix.AlgorithmIdentifier{Algorithm: hash}, digest}, 1, time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := pkcs7.NewSignedData(info)
	if err != nil {
		t.Fatal(err)
	}
	signed.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	signed.SetContentType(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4})
	for _, cert := range extra {
		signed.AddCertificate(cert)
	}
	if err := signed.AddSigner(leaf, key, pkcs7.SignerInfoConfig{}); err != nil {
		t.Fatal(err)
	}
	token, err := signed.Finish()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := asn1.Marshal(struct {
		Status struct{ Status int }
		Token  asn1.RawValue
	}{Token: asn1.RawValue{FullBytes: token}})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestVerifyTimestampResponse(t *testing.T) {
	key := testcert.ECDSA(t)
	chain := testcert.Chain(t, key)
	other := testcert.Chain(t, key)
	policy, nonce := asn1.ObjectIdentifier{1, 2, 3, 4, 5}, big.NewInt(42)
	root := testcert.CA(t, "root", testcert.ECDSA(t))
	expiredCA := testcert.Intermediate(t, root, testcert.ECDSA(t), func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) })
	expired := []*x509.Certificate{testcert.TSA(t, expiredCA, key), expiredCA.Cert, root.Cert}
	uncritical := testcert.Chain(t, key, func(c *x509.Certificate) {
		c.ExtraExtensions = []pkix.Extension{testcert.EKU(t, false, tsx509.EKUTimestampingOID)}
	})
	extraEKU := testcert.Chain(t, key, func(c *x509.Certificate) {
		c.ExtraExtensions = []pkix.Extension{testcert.EKU(t, true, tsx509.EKUTimestampingOID, asn1.ObjectIdentifier{1, 2, 3, 4, 5})}
	})
	hashed := func(hash crypto.Hash) func(*timestamp.Timestamp) {
		return func(ts *timestamp.Timestamp) {
			h := hash.New()
			h.Write([]byte(message))
			ts.HashAlgorithm, ts.HashedMessage = hash, h.Sum(nil)
		}
	}
	withPolicy := func(ts *timestamp.Timestamp) { ts.Policy = policy }
	withNonce := func(ts *timestamp.Timestamp) { ts.Nonce = nonce }
	halfAnHourAgo := func(ts *timestamp.Timestamp) { ts.Time = time.Now().Add(-30 * time.Minute) }

	for _, tc := range []struct {
		name     string
		chain    []*x509.Certificate // chain if nil
		edit     func(*timestamp.Timestamp)
		artifact string // message if empty
		opts     VerifyOpts
		wantErr  string // empty if the response is good
	}{
		{name: "minimal"},
		{name: "SHA-384 imprint", edit: hashed(crypto.SHA384)},
		{name: "SHA-512 imprint", edit: hashed(crypto.SHA512)},
		{name: "another artifact", artifact: message + "XXX", wantErr: "hashed messages don't match"},
		{name: "expected policy", edit: withPolicy, opts: VerifyOpts{OID: policy}},
		{name: "another policy", opts: VerifyOpts{OID: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 3}}, wantErr: "OID content does not match"},
		{name: "shorter policy", edit: withPolicy, opts: VerifyOpts{OID: policy[:4]}, wantErr: "OID lengths do not match"},
		{name: "post-quantum policy", edit: func(ts *timestamp.Timestamp) { ts.Policy = tsx509.PolicyOIDPQC }, wantErr: "requires an ML-DSA certificate chain"},
		{name: "expected nonce", edit: withNonce, opts: VerifyOpts{Nonce: nonce}},
		{name: "another nonce", edit: withNonce, opts: VerifyOpts{Nonce: big.NewInt(43)}, wantErr: "does not match TSR nonce"},
		{name: "no nonce", opts: VerifyOpts{Nonce: nonce}, wantErr: "does not contain a nonce"},
		{name: "expected common name", opts: VerifyOpts{CommonName: "tsa"}},
		{name: "another common name", opts: VerifyOpts{CommonName: "root"}, wantErr: "does not match the provided Common Name"},
		{name: "expected certificate", opts: VerifyOpts{TSACertificate: chain[0]}},
		{name: "another certificate for the same key", opts: VerifyOpts{TSACertificate: other[0]}, wantErr: "does not match the provided TSA certificate"},
		{name: "another root", opts: VerifyOpts{Roots: other[2:]}, wantErr: "unknown authority"},
		{name: "chain expired since", chain: expired, edit: halfAnHourAgo},
		{name: "chain expired before", chain: expired, wantErr: "expired"},
		{name: "EKU not critical", chain: uncritical, wantErr: "must set EKU to critical"},
		{name: "extra EKU", chain: extraEKU, wantErr: "expected only one"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.chain == nil {
				tc.chain = chain
			}
			if tc.edit == nil {
				tc.edit = func(*timestamp.Timestamp) {}
			}
			if tc.artifact == "" {
				tc.artifact = message
			}
			tc.opts.Intermediates = tc.chain[1:2]
			if tc.opts.Roots == nil {
				tc.opts.Roots = tc.chain[2:]
			}
			ts, err := VerifyTimestampResponse(respond(t, tc.chain[0], key, crypto.SHA256, tc.edit), strings.NewReader(tc.artifact), tc.opts)
			if tc.wantErr == "" && (err != nil || ts == nil) {
				t.Errorf("got %v, %v", ts, err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr) || ts != nil) {
				t.Errorf("got %v, %v, want error %q", ts, err, tc.wantErr)
			}
		})
	}
}

// If a bit in the response changes, verification must fail or return the same
// timestamp. If the response has a certificate, the parser already checks the
// signature, so this test also runs without one.
func TestVerifyTimestampResponseTampered(t *testing.T) {
	for name, withCert := range map[string]bool{"with the certificate": true, "without the certificate": false} {
		t.Run(name, func(t *testing.T) { testTampered(t, withCert) })
	}
}

func testTampered(t *testing.T, withCert bool) {
	key := testcert.ECDSA(t)
	chain := testcert.Chain(t, key)
	resp := respond(t, chain[0], key, crypto.SHA256, func(ts *timestamp.Timestamp) { ts.AddTSACertificate = withCert })
	opts := VerifyOpts{TSACertificate: chain[0], Intermediates: chain[1:2], Roots: chain[2:]}
	want, err := VerifyTimestampResponse(resp, strings.NewReader(message), opts)
	if err != nil {
		t.Fatal(err)
	}
	for i := range resp {
		tampered := bytes.Clone(resp)
		tampered[i] ^= 1
		got, err := VerifyTimestampResponse(tampered, strings.NewReader(message), opts)
		if err == nil && (!got.Time.Equal(want.Time) || got.SerialNumber.Cmp(want.SerialNumber) != 0 || !got.Policy.Equal(want.Policy) || !bytes.Equal(got.HashedMessage, want.HashedMessage)) {
			t.Errorf("byte %d of %d: accepted a changed timestamp", i, len(resp))
		}
	}
}

func TestVerifyTimestampResponseMalformed(t *testing.T) {
	for name, tc := range map[string]struct {
		resp    []byte
		wantErr string
	}{
		"rejection with badAlg":   {[]byte{0x30, 9, 0x30, 7, 2, 1, 2, 3, 2, 7, 0x80}, "the request is rejected"},
		"granted without a token": {[]byte{0x30, 5, 0x30, 3, 2, 1, 0}, "timestamp response is not valid"},
		"garbage":                 {[]byte("x"), "error parsing response"},
		"empty":                   {nil, "error parsing response"},
	} {
		if ts, err := VerifyTimestampResponse(tc.resp, strings.NewReader(message), VerifyOpts{}); ts != nil || err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: got %v, %v, want error %q", name, ts, err, tc.wantErr)
		}
	}
}

func TestVerifyTimestampResponseSHA1Imprint(t *testing.T) {
	key := testcert.ECDSA(t)
	chain := testcert.Chain(t, key)
	digest := sha1.Sum([]byte(message))
	resp := respondRaw(t, chain[0], key, pkcs7.OIDDigestAlgorithmSHA1, digest[:])
	opts := VerifyOpts{Intermediates: chain[1:2], Roots: chain[2:]}
	if _, err := VerifyTimestampResponse(resp, strings.NewReader(message), opts); !errors.Is(err, ErrWeakHashAlg) {
		t.Errorf("expected error %v, got %v", ErrWeakHashAlg, err)
	}
}

func TestVerifyTimestampResponseEmbeddedChain(t *testing.T) {
	key := testcert.ECDSA(t)
	chain := testcert.Chain(t, key)
	resp := respond(t, chain[0], key, crypto.SHA256, func(ts *timestamp.Timestamp) { ts.Certificates = chain[1:] })
	if _, err := VerifyTimestampResponse(resp, strings.NewReader(message), VerifyOpts{Roots: chain[2:]}); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	// A root certificate in the response must not be trusted.
	if _, err := VerifyTimestampResponse(resp, strings.NewReader(message), VerifyOpts{Roots: testcert.Chain(t, key)[2:]}); err == nil {
		t.Error("expected an error with another root")
	}
}

func TestVerifyTimestampResponseUnreadableArtifact(t *testing.T) {
	key := testcert.ECDSA(t)
	chain := testcert.Chain(t, key)
	artifact := io.MultiReader(strings.NewReader(message), iotest.ErrReader(errors.New("read error")))
	_, err := VerifyTimestampResponse(respond(t, chain[0], key, crypto.SHA256), artifact, VerifyOpts{Intermediates: chain[1:2], Roots: chain[2:]})
	if err == nil || !strings.Contains(err.Error(), "read error") {
		t.Errorf("got error %v", err)
	}
}

func TestVerifyTimestampResponseMLDSA(t *testing.T) {
	key := testcert.MLDSA(t)
	chain := testcert.Chain(t, key)
	opts := VerifyOpts{Intermediates: chain[1:2], Roots: chain[2:]}
	pqc := func(ts *timestamp.Timestamp) { ts.Policy = tsx509.PolicyOIDPQC }
	if _, err := VerifyTimestampResponse(respond(t, chain[0], key, crypto.SHA512, pqc), strings.NewReader(message), opts); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
	_, err := VerifyTimestampResponse(respond(t, chain[0], key, crypto.SHA512), strings.NewReader(message), opts)
	if err == nil || !strings.Contains(err.Error(), "does not support ML-DSA") {
		t.Errorf("with the policy for other keys: got error %v", err)
	}
}

func TestVerifyNonce(t *testing.T) {
	type test struct {
		nonceStr            string
		missingNonce        bool
		expectVerifySuccess bool
	}

	tests := []test{
		{
			nonceStr:            "312432523523431424141",
			expectVerifySuccess: true,
		},
		{
			nonceStr:            "9874325235234314241230",
			expectVerifySuccess: false,
		},
		{
			// A nonce was requested but the response omits it. This must be
			// rejected rather than panicking on the nil comparison.
			missingNonce:        true,
			expectVerifySuccess: false,
		},
	}

	for _, tc := range tests {
		optsBigIntStr := "312432523523431424141"
		optsNonce, ok := new(big.Int).SetString(optsBigIntStr, 10)
		if !ok {
			t.Fatalf("unexpected failure to create big int from string: %s", optsBigIntStr)
		}
		opts := VerifyOpts{
			Nonce: optsNonce,
		}

		var providedNonce *big.Int
		if !tc.missingNonce {
			providedNonce, ok = new(big.Int).SetString(tc.nonceStr, 10)
			if !ok {
				t.Fatalf("unexpected failure to create big int from string: %s", tc.nonceStr)
			}
		}

		err := verifyNonce(providedNonce, opts)
		if tc.expectVerifySuccess && err != nil {
			t.Errorf("expected verification to fail \n provided nonce %s should not match opts nonce %s", tc.nonceStr, optsBigIntStr)
		}
		if !tc.expectVerifySuccess && err == nil {
			t.Errorf("expected verification to pass \n provided nonce %s should match opts nonce %s", tc.nonceStr, optsBigIntStr)
		}
	}
}

func TestVerifyLeafCert(t *testing.T) {
	type test struct {
		useOptsCert         bool
		useTSCert           bool
		onlyCACerts         bool
		expectVerifySuccess bool
		expectedErrMsg      string
	}

	tests := []test{
		{
			useOptsCert:         false,
			useTSCert:           false,
			expectVerifySuccess: false,
			expectedErrMsg:      "signer certificate is required",
		},
		{
			useOptsCert:         true,
			useTSCert:           false,
			expectVerifySuccess: true,
		},
		{
			useOptsCert:         false,
			useTSCert:           true,
			expectVerifySuccess: true,
		},
		{
			useOptsCert:         true,
			useTSCert:           true,
			expectVerifySuccess: true,
		},
		// test when a chain only contains CA certificates
		{
			onlyCACerts:         true,
			expectVerifySuccess: false,
			expectedErrMsg:      "signer certificate is required",
		},
	}

	for _, tc := range tests {
		criticalExtension := pkix.Extension{
			Id:       EKUOID,
			Critical: true,
		}

		sampleCert := &x509.Certificate{
			Raw:          []byte("abc123"),
			RawIssuer:    []byte("abc123"),
			SerialNumber: big.NewInt(int64(123)),
			Extensions:   []pkix.Extension{criticalExtension},
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
			Subject: pkix.Name{
				CommonName: "TSA-Service",
			},
		}

		opts := VerifyOpts{}
		ts := timestamp.Timestamp{}

		if tc.useOptsCert {
			opts.TSACertificate = sampleCert
			opts.CommonName = sampleCert.Subject.CommonName
		}

		if tc.useTSCert {
			ts.Certificates = []*x509.Certificate{sampleCert}
		}

		var testSigner *x509.Certificate
		if tc.useTSCert || tc.useOptsCert {
			testSigner = sampleCert
		}

		if tc.onlyCACerts {
			sampleCert.IsCA = true
			ts.Certificates = []*x509.Certificate{sampleCert}
		}

		err := verifyLeafCert(testSigner, nil, opts)

		if err != nil && tc.expectVerifySuccess {
			t.Fatalf("expected error to be nil, actual error: %v", err)
		}

		if err != nil && !strings.Contains(err.Error(), tc.expectedErrMsg) {
			t.Fatalf("expected error message %s, got %s", tc.expectedErrMsg, err.Error())
		}

		if err == nil && !tc.expectVerifySuccess {
			t.Fatal("expected error not to be nil")
		}
	}
}

// A certificate that asserts the CA bit but carries the timestamping EKU must
// not be accepted as a TSA leaf, per RFC 3161 2.3.
func TestVerifyLeafCertRejectsCACertificate(t *testing.T) {
	criticalExtension := pkix.Extension{
		Id:       EKUOID,
		Critical: true,
	}

	caCert := &x509.Certificate{
		Raw:                   []byte("abc123"),
		RawIssuer:             []byte("abc123"),
		SerialNumber:          big.NewInt(int64(123)),
		Extensions:            []pkix.Extension{criticalExtension},
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		BasicConstraintsValid: true,
		IsCA:                  true,
		Subject: pkix.Name{
			CommonName: "TSA-Service",
		},
	}

	err := verifyLeafCert(caCert, nil, VerifyOpts{})
	if err == nil {
		t.Fatal("expected verification to fail for a CA certificate used as a timestamping leaf")
	}
	if !strings.Contains(err.Error(), "end-entity") {
		t.Fatalf("expected an end-entity error, got %s", err.Error())
	}
}

// A leaf whose key usage does not permit signing must not be accepted as a
// TSA signer, even when it chains to a trusted root with the timestamping EKU.
func TestVerifyTimestampResponseLeafKeyUsage(t *testing.T) {
	key := testcert.ECDSA(t)

	tests := []struct {
		name      string
		keyUsage  x509.KeyUsage
		expectErr bool
	}{
		{name: "no key usage", keyUsage: 0},
		{name: "digitalSignature", keyUsage: x509.KeyUsageDigitalSignature},
		{name: "contentCommitment", keyUsage: x509.KeyUsageContentCommitment},
		{name: "keyAgreement", keyUsage: x509.KeyUsageKeyAgreement, expectErr: true},
		{name: "keyEncipherment", keyUsage: x509.KeyUsageKeyEncipherment, expectErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			chain := testcert.Chain(t, key, func(c *x509.Certificate) { c.KeyUsage = tc.keyUsage })
			opts := VerifyOpts{Roots: chain[2:], Intermediates: chain[1:2]}
			_, err := VerifyTimestampResponse(respond(t, chain[0], key, crypto.SHA256), strings.NewReader(message), opts)
			if tc.expectErr {
				if err == nil || !strings.Contains(err.Error(), "key usage") {
					t.Fatalf("expected a key usage error, got %v", err)
				}
			} else if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestVerifySubjectCommonName(t *testing.T) {
	type test struct {
		optsCommonName      string
		providedCommonName  string
		expectVerifySuccess bool
	}

	tests := []test{
		{
			optsCommonName:      "Sigstore TSA",
			providedCommonName:  "Sigstore TSA",
			expectVerifySuccess: true,
		},
		{
			optsCommonName:      "Sigstore TSA",
			providedCommonName:  "SomeOtherStore",
			expectVerifySuccess: false,
		},
	}
	for _, tc := range tests {
		opts := VerifyOpts{
			CommonName: tc.optsCommonName,
		}

		cert := x509.Certificate{
			Subject: pkix.Name{
				CommonName:   tc.providedCommonName,
				Organization: []string{"Sigstore"},
			},
		}
		err := verifySubjectCommonName(&cert, opts)
		if err != nil && tc.expectVerifySuccess {
			t.Errorf("expected verification to pass \n provided common name %s should match opts common name %s", tc.providedCommonName, tc.optsCommonName)
		}
		if err == nil && !tc.expectVerifySuccess {
			t.Errorf("expected verification to fail \n provided common name %s should not match opts common name %s", tc.providedCommonName, tc.optsCommonName)
		}
	}
}

func TestVerifyESSCertID(t *testing.T) {
	type test struct {
		optsIssuer           pkix.Name
		optsSerialNumber     string
		providedIssuer       pkix.Name
		providedSerialNumber string
		expectVerifySuccess  bool
	}

	tests := []test{
		{
			optsIssuer: pkix.Name{
				CommonName:   "Sigstore CA",
				Organization: []string{"Sigstore"},
			},
			optsSerialNumber: "312432523523431424141",
			providedIssuer: pkix.Name{
				CommonName:   "Sigstore CA",
				Organization: []string{"Sigstore"},
			},
			providedSerialNumber: "312432523523431424141",
			expectVerifySuccess:  true,
		},
		{
			optsIssuer: pkix.Name{
				CommonName:   "Sigstore CA",
				Organization: []string{"Sigstore"},
			},
			optsSerialNumber: "312432523523431424141",
			providedIssuer: pkix.Name{
				CommonName:   "Sigstore CA",
				Organization: []string{"Sigstore"},
			},
			providedSerialNumber: "4567523523431424141",
			expectVerifySuccess:  false,
		},
		{
			optsIssuer: pkix.Name{
				CommonName:   "Sigstore CA",
				Organization: []string{"Sigstore"},
			},
			optsSerialNumber: "312432523523431424141",
			providedIssuer: pkix.Name{
				CommonName:   "Another CA",
				Organization: []string{"Sigstore"},
			},
			providedSerialNumber: "312432523523431424141",
			expectVerifySuccess:  false,
		},
	}

	for _, tc := range tests {
		optsSerialNumber, ok := new(big.Int).SetString(tc.optsSerialNumber, 10)
		if !ok {
			t.Fatalf("unexpected failure to create big int from string: %s", tc.optsSerialNumber)
		}

		optsRawIssuer, err := json.Marshal(tc.optsIssuer)
		if err != nil {
			t.Fatalf("unexpected failure while marshalling issuer object")
		}
		opts := VerifyOpts{
			TSACertificate: &x509.Certificate{
				Issuer:       tc.optsIssuer,
				RawIssuer:    optsRawIssuer,
				SerialNumber: optsSerialNumber,
			},
		}

		providedSerialNumber, ok := new(big.Int).SetString(tc.providedSerialNumber, 10)
		if !ok {
			t.Fatalf("unexpected failure to create big int from string: %s", tc.providedSerialNumber)
		}

		providedRawIssuer, err := json.Marshal(tc.providedIssuer)
		if err != nil {
			t.Fatalf("unexpected failure while marshalling issuer object")
		}
		cert := x509.Certificate{
			Issuer:       tc.providedIssuer,
			RawIssuer:    providedRawIssuer,
			SerialNumber: providedSerialNumber,
		}
		err = verifyESSCertID(&cert, opts)
		if err != nil && tc.expectVerifySuccess {
			t.Errorf("expected verification to pass: %s", err.Error())
		}
		if err == nil && !tc.expectVerifySuccess {
			t.Errorf("expected verification to fail")
		}
	}
}

func TestVerifyLeafExtendedKeyUsage(t *testing.T) {
	type test struct {
		eku                 []x509.ExtKeyUsage
		unknownEKU          []asn1.ObjectIdentifier
		expectVerifySuccess bool
	}

	tests := []test{
		{
			eku:                 []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
			expectVerifySuccess: true,
		},
		{
			eku:                 []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping, x509.ExtKeyUsageIPSECTunnel},
			expectVerifySuccess: false,
		},
		{
			eku:                 []x509.ExtKeyUsage{x509.ExtKeyUsageIPSECTunnel},
			expectVerifySuccess: false,
		},
		{
			// timestamping plus an unrecognised key purpose OID, which
			// crypto/x509 records under UnknownExtKeyUsage
			eku:                 []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
			unknownEKU:          []asn1.ObjectIdentifier{{1, 2, 3, 4, 5}},
			expectVerifySuccess: false,
		},
		{
			// only an unrecognised key purpose, no timestamping
			unknownEKU:          []asn1.ObjectIdentifier{{1, 2, 3, 4, 5}},
			expectVerifySuccess: false,
		},
	}

	for _, tc := range tests {
		cert := x509.Certificate{
			ExtKeyUsage:        tc.eku,
			UnknownExtKeyUsage: tc.unknownEKU,
		}

		err := verifyLeafExtendedKeyUsage(&cert)
		if err != nil && tc.expectVerifySuccess {
			t.Errorf("expected verifyLeafExtendedKeyUsage to return nil error")
		}
		if err == nil && !tc.expectVerifySuccess {
			t.Errorf("expected verification to fail")
		}
	}
}

func TestVerifyIntermediateExtendedKeyUsage(t *testing.T) {
	type test struct {
		eku                 []x509.ExtKeyUsage
		expectVerifySuccess bool
	}

	tests := []test{
		{
			eku:                 []x509.ExtKeyUsage{},
			expectVerifySuccess: true,
		},
		{
			eku:                 []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
			expectVerifySuccess: true,
		},
		{
			eku:                 []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping, x509.ExtKeyUsageIPSECTunnel},
			expectVerifySuccess: true,
		},
		{
			eku:                 []x509.ExtKeyUsage{x509.ExtKeyUsageAny, x509.ExtKeyUsageIPSECTunnel},
			expectVerifySuccess: true,
		},
		{
			eku:                 []x509.ExtKeyUsage{x509.ExtKeyUsageIPSECTunnel},
			expectVerifySuccess: false,
		},
	}

	for _, tc := range tests {
		cert := x509.Certificate{
			ExtKeyUsage: tc.eku,
		}

		err := verifyIntermediateExtendedKeyUsage(&cert)
		if err != nil && tc.expectVerifySuccess {
			t.Errorf("expected verifyIntermediateExtendedKeyUsage to return nil error")
		}
		if err == nil && !tc.expectVerifySuccess {
			t.Errorf("expected verification to fail")
		}
	}
}

func TestVerifyPolicyOIDMatchesSignerKeyType(t *testing.T) {
	ecdsaChain, mldsaChain := testcert.Chain(t, testcert.ECDSA(t)), testcert.Chain(t, testcert.MLDSA(t))
	ecdsaLeafCert, ecdsaRootCert := ecdsaChain[0], ecdsaChain[2]
	mldsaLeafCert, mldsaRootCert := mldsaChain[0], mldsaChain[2]

	customOID := asn1.ObjectIdentifier{1, 2, 3, 4, 5}

	tests := []struct {
		name           string
		policyOID      asn1.ObjectIdentifier
		signerCert     *x509.Certificate
		verifiedChains [][]*x509.Certificate
		expectErr      bool
	}{
		{"non-PQC OID with classical signer", tsx509.PolicyOID, ecdsaLeafCert, [][]*x509.Certificate{{ecdsaLeafCert, ecdsaRootCert}}, false},
		{"non-PQC OID with ML-DSA signer", tsx509.PolicyOID, mldsaLeafCert, [][]*x509.Certificate{{mldsaLeafCert, mldsaRootCert}}, true},
		{"PQC OID with classical signer", tsx509.PolicyOIDPQC, ecdsaLeafCert, [][]*x509.Certificate{{ecdsaLeafCert, ecdsaRootCert}}, true},
		{"PQC OID with ML-DSA signer", tsx509.PolicyOIDPQC, mldsaLeafCert, [][]*x509.Certificate{{mldsaLeafCert, mldsaRootCert}}, false},
		{"custom OID with classical signer", customOID, ecdsaLeafCert, [][]*x509.Certificate{{ecdsaLeafCert, ecdsaRootCert}}, false},
		{"custom OID with ML-DSA signer", customOID, mldsaLeafCert, [][]*x509.Certificate{{mldsaLeafCert, mldsaRootCert}}, false},
		{"non-PQC OID with classical signer and ML-DSA root", tsx509.PolicyOID, ecdsaLeafCert, [][]*x509.Certificate{{ecdsaLeafCert, mldsaRootCert}}, true},
		{"non-PQC OID with a classical root and an ML-DSA root", tsx509.PolicyOID, ecdsaLeafCert, [][]*x509.Certificate{{ecdsaLeafCert, mldsaRootCert}, {ecdsaLeafCert, ecdsaRootCert}}, false},
		{"PQC OID with with ML-DSA signer and classical root", tsx509.PolicyOIDPQC, mldsaLeafCert, [][]*x509.Certificate{{mldsaLeafCert, ecdsaRootCert}}, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyPolicyOIDMatchesSignerKeyType(tc.policyOID, tc.signerCert, tc.verifiedChains)
			if tc.expectErr && err == nil {
				t.Errorf("expected an error, got nil")
			}
			if !tc.expectErr && err != nil {
				t.Errorf("expected no error, got: %v", err)
			}
		})
	}
}

func createSignedTimestamp(t *testing.T, certChain []*x509.Certificate, key crypto.Signer, tsHasCerts bool) *timestamp.Timestamp {
	t.Helper()
	ts, err := timestamp.ParseResponse(respond(t, certChain[0], key, crypto.SHA256, func(ts *timestamp.Timestamp) { ts.AddTSACertificate = tsHasCerts }))
	if err != nil {
		t.Fatalf("failed to parse timestamp response: %v", err)
	}
	return ts
}

func TestVerifyTSRWithChain(t *testing.T) {
	key := testcert.ECDSA(t)
	certChain := testcert.Chain(t, key)
	altCertChain := testcert.Chain(t, testcert.ECDSA(t))
	tsWithCerts := createSignedTimestamp(t, certChain, key, true)
	tsWithoutCerts := createSignedTimestamp(t, certChain, key, false)

	// get certificates
	leaf := certChain[0]
	altLeaf := altCertChain[0]
	intermediate := certChain[1]
	root := certChain[2]

	// invalidate the intermediate certificate
	var invalidIntermediate = *certChain[1]
	invalidIntermediate.RawIssuer = nil
	invalidIntermediate.Issuer = pkix.Name{}

	type test struct {
		name                string
		ts                  *timestamp.Timestamp
		opts                VerifyOpts
		expectVerifySuccess bool
	}

	tests := []test{
		{
			name: "Verification is successful with included leaf certificate in timestamp",
			ts:   tsWithCerts,
			opts: VerifyOpts{
				Roots:         []*x509.Certificate{root},
				Intermediates: []*x509.Certificate{intermediate},
			},
			expectVerifySuccess: true,
		},
		{
			name: "Verification fails due to invalid nil root certificate",
			ts:   tsWithCerts,
			opts: VerifyOpts{
				Roots:         []*x509.Certificate{nil},
				Intermediates: []*x509.Certificate{intermediate},
			},
			expectVerifySuccess: false,
		},
		{
			name: "Verification fails due to invalid intermediate certificate",
			ts:   tsWithCerts,
			opts: VerifyOpts{
				Roots:         []*x509.Certificate{root},
				Intermediates: []*x509.Certificate{&invalidIntermediate},
			},
			expectVerifySuccess: false,
		},
		{
			name: "Verification fails due to missing intermediate certificate",
			ts:   tsWithCerts,
			opts: VerifyOpts{
				Roots: []*x509.Certificate{root},
			},
			expectVerifySuccess: false,
		},
		{
			name: "Verification succeeds with same certificate embedded and provided",
			ts:   tsWithCerts,
			opts: VerifyOpts{
				Roots:          []*x509.Certificate{root},
				Intermediates:  []*x509.Certificate{intermediate},
				TSACertificate: leaf,
			},
			expectVerifySuccess: true,
		},
		{
			name: "Verification fails with embedded and provided certificate mismatch",
			ts:   tsWithCerts,
			opts: VerifyOpts{
				Roots:          []*x509.Certificate{root},
				Intermediates:  []*x509.Certificate{intermediate},
				TSACertificate: altLeaf,
			},
			expectVerifySuccess: false,
		},
		{
			name: "Verification fails due to missing root certificate",
			ts:   tsWithCerts,
			opts: VerifyOpts{
				Intermediates: []*x509.Certificate{intermediate},
			},
			expectVerifySuccess: false,
		},
		{
			name:                "Verification fails due to missing root and intermediate certificates",
			ts:                  tsWithCerts,
			opts:                VerifyOpts{},
			expectVerifySuccess: false,
		},
		{
			name: "Verification fails due to missing leaf certificate",
			ts:   tsWithoutCerts,
			opts: VerifyOpts{
				Roots:         []*x509.Certificate{root},
				Intermediates: []*x509.Certificate{intermediate},
			},
			expectVerifySuccess: false,
		},
		{
			name: "Verification is successful with out of band leaf certificate",
			ts:   tsWithoutCerts,
			opts: VerifyOpts{
				Roots:          []*x509.Certificate{root},
				Intermediates:  []*x509.Certificate{intermediate},
				TSACertificate: leaf,
			},
			expectVerifySuccess: true,
		},
		{
			name: "Verification succeeds with CurrentTime within cert validity",
			ts:   tsWithCerts,
			opts: VerifyOpts{
				Roots:         []*x509.Certificate{root},
				Intermediates: []*x509.Certificate{intermediate},
				CurrentTime:   time.Now(),
			},
			expectVerifySuccess: true,
		},
		{
			name: "Verification fails when CurrentTime is after cert expiry",
			ts:   tsWithCerts,
			opts: VerifyOpts{
				Roots:         []*x509.Certificate{root},
				Intermediates: []*x509.Certificate{intermediate},
				CurrentTime:   time.Now().Add(20 * 365 * 24 * time.Hour),
			},
			expectVerifySuccess: false,
		},
		{
			name: "Verification fails when CurrentTime is before cert validity",
			ts:   tsWithCerts,
			opts: VerifyOpts{
				Roots:         []*x509.Certificate{root},
				Intermediates: []*x509.Certificate{intermediate},
				CurrentTime:   time.Now().Add(-24 * time.Hour),
			},
			expectVerifySuccess: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := verifyTSRWithChain(tc.ts, tc.opts)
			if tc.expectVerifySuccess && err != nil {
				t.Errorf("unexpectedly failed \nExpected verifyTSRWithChain to successfully verify certificate chain, err: %v", err)
			} else if !tc.expectVerifySuccess && err == nil {
				t.Errorf("unexpectedly passed \nExpected verifyTSRWithChain to fail verification")
			}
		})
	}
}

// Anyone can add certificates to a response, because the signature doesn't cover
// them. Checks of the TSA certificate must only look at the signer's certificate.
func TestVerifyTimestampResponseWithOutOfChainCert(t *testing.T) {
	key := testcert.ECDSA(t)
	chain := testcert.Chain(t, key)
	other := testcert.CA(t, "other", testcert.ECDSA(t))
	spoofed := testcert.TSA(t, other, testcert.ECDSA(t), func(c *x509.Certificate) { c.Subject.CommonName = "spoofed" })
	digest := sha256.Sum256([]byte(message))
	resp := respondRaw(t, chain[0], key, pkcs7.OIDDigestAlgorithmSHA256, digest[:], spoofed)

	for _, tc := range []struct {
		name    string
		opts    VerifyOpts
		wantErr string
	}{
		{"signer's common name", VerifyOpts{CommonName: "tsa"}, ""},
		{"signer's certificate", VerifyOpts{TSACertificate: chain[0]}, ""},
		{"spoofed common name", VerifyOpts{CommonName: "spoofed"}, "does not match the provided Common Name"},
		{"spoofed certificate", VerifyOpts{TSACertificate: spoofed}, "does not match the provided TSA certificate"},
		{"root of the spoofed certificate", VerifyOpts{Roots: []*x509.Certificate{other.Cert}}, "unknown authority"},
	} {
		tc.opts.Intermediates = chain[1:2]
		if tc.opts.Roots == nil {
			tc.opts.Roots = chain[2:]
		}
		_, err := VerifyTimestampResponse(resp, strings.NewReader(message), tc.opts)
		if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%s: got error %v, want %q", tc.name, err, tc.wantErr)
		}
	}
}

func TestVerifyLeafAndIntermediatesTimestampingEKU(t *testing.T) {
	leaf := &x509.Certificate{
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}

	intermediateAuthorized := &x509.Certificate{
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}

	intermediateUnrestricted := &x509.Certificate{
		ExtKeyUsage: []x509.ExtKeyUsage{},
	}

	intermediateUnauthorized := &x509.Certificate{
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	root := &x509.Certificate{}

	tests := []struct {
		name        string
		chains      [][]*x509.Certificate
		expectError bool
	}{
		{
			name: "Single chain: Authorized Intermediate",
			chains: [][]*x509.Certificate{
				{leaf, intermediateAuthorized, root},
			},
			expectError: false,
		},
		{
			name: "Single chain: Unrestricted Intermediate",
			chains: [][]*x509.Certificate{
				{leaf, intermediateUnrestricted, root},
			},
			expectError: false,
		},
		{
			name: "Single chain: Unauthorized Intermediate",
			chains: [][]*x509.Certificate{
				{leaf, intermediateUnauthorized, root},
			},
			expectError: true,
		},
		{
			name: "Single chain: The EKU of the root doesn't matter",
			chains: [][]*x509.Certificate{
				{leaf, intermediateAuthorized, intermediateUnauthorized},
			},
			expectError: false,
		},
		{
			name: "Multiple chains: One unauthorized, one authorized (Cross-signed CA scenario)",
			chains: [][]*x509.Certificate{
				{leaf, intermediateUnauthorized, root},
				{leaf, intermediateAuthorized, root},
			},
			expectError: false,
		},
		{
			name: "Multiple chains: All unauthorized",
			chains: [][]*x509.Certificate{
				{leaf, intermediateUnauthorized, root},
				{leaf, intermediateUnauthorized, root},
			},
			expectError: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyLeafAndIntermediatesTimestampingEKU(leaf, tc.chains)
			if tc.expectError && err == nil {
				t.Errorf("expected error, got nil")
			}
			if !tc.expectError && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestVerifyTimestampResponseSignerDigestAlgorithm(t *testing.T) {
	key := testcert.ECDSA(t)
	certChain := testcert.Chain(t, key)
	opts := VerifyOpts{Roots: certChain[2:], Intermediates: certChain[1:2]}

	tests := []struct {
		name        string
		signerHash  crypto.Hash
		expectedErr error
	}{
		{name: "SHA-256 signer", signerHash: crypto.SHA256},
		{name: "SHA-384 signer", signerHash: crypto.SHA384},
		{name: "SHA-512 signer", signerHash: crypto.SHA512},
		{name: "SHA-1 signer", signerHash: crypto.SHA1, expectedErr: ErrWeakHashAlg},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := VerifyTimestampResponse(respond(t, certChain[0], key, tc.signerHash), strings.NewReader(message), opts)
			if tc.expectedErr == nil && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if tc.expectedErr != nil && !errors.Is(err, tc.expectedErr) {
				t.Errorf("expected error %v, got %v", tc.expectedErr, err)
			}
		})
	}

	// pkcs7 verifies an ecdsa-with-SHA1 or sha1WithRSAEncryption signature
	// with SHA-1 even when the digest algorithm is SHA-256, so the signature
	// algorithm is checked too.
	ts, err := timestamp.ParseResponse(respond(t, certChain[0], key, crypto.SHA256))
	if err != nil {
		t.Fatalf("unexpectedly failed to parse timestamp response: %v", err)
	}
	p7Message, err := pkcs7.Parse(ts.RawToken)
	if err != nil {
		t.Fatalf("unexpectedly failed to parse token: %v", err)
	}
	if err := verifySignerAlgorithms(p7Message); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, sigAlg := range []asn1.ObjectIdentifier{
		pkcs7.OIDDigestAlgorithmECDSASHA1,
		pkcs7.OIDEncryptionAlgorithmRSASHA1,
	} {
		p7Message.Signers[0].DigestEncryptionAlgorithm.Algorithm = sigAlg
		if err := verifySignerAlgorithms(p7Message); !errors.Is(err, ErrWeakHashAlg) {
			t.Errorf("signature algorithm %s: expected error %v, got %v", sigAlg, ErrWeakHashAlg, err)
		}
	}
	p7Message.Signers[0].DigestAlgorithm.Algorithm = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 4} // SHA-224
	if err := verifySignerAlgorithms(p7Message); !errors.Is(err, ErrUnsupportedHashAlg) {
		t.Errorf("SHA-224: expected error %v, got %v", ErrUnsupportedHashAlg, err)
	}
}

// v2 servers can sign with keys that v3 servers don't accept. Clients still have
// to verify their timestamps.
func TestVerifyTimestampResponseKeyTypes(t *testing.T) {
	p224, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, ed25519Key, _ := ed25519.GenerateKey(rand.Reader)
	for name, key := range map[string]crypto.Signer{
		"ECDSA P-224": p224, "ECDSA P-256": p256, "ECDSA P-384": p384, "ECDSA P-521": p521, "RSA": rsaKey, "Ed25519": ed25519Key,
	} {
		chain := testcert.Chain(t, key)
		opts := VerifyOpts{Intermediates: chain[1:2], Roots: chain[2:]}
		if _, err := VerifyTimestampResponse(respond(t, chain[0], key, crypto.SHA256), strings.NewReader(message), opts); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// pssSigner makes pkcs7 sign with RSA-PSS.
type pssSigner struct {
	*rsa.PrivateKey
	alg x509.SignatureAlgorithm
}

func (s pssSigner) X509SignatureAlgorithm() x509.SignatureAlgorithm { return s.alg }

func TestVerifyTimestampResponseRSAPSS(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	chain := testcert.Chain(t, key)
	opts := VerifyOpts{TSACertificate: chain[0], Intermediates: chain[1:2], Roots: chain[2:]}

	for _, tc := range []struct {
		name    string
		key     crypto.Signer
		hash    crypto.Hash
		wantErr string // empty if the response is good
	}{
		{"PKCS #1 v1.5", key, crypto.SHA256, ""},
		{"RSA-PSS with SHA-256", pssSigner{key, x509.SHA256WithRSAPSS}, crypto.SHA256, "RSA-PSS is not supported"},
		{"RSA-PSS with SHA-384", pssSigner{key, x509.SHA384WithRSAPSS}, crypto.SHA384, "RSA-PSS is not supported"},
		{"RSA-PSS with SHA-512", pssSigner{key, x509.SHA512WithRSAPSS}, crypto.SHA512, "RSA-PSS is not supported"},
	} {
		for _, withCert := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, certificate in response: %t", tc.name, withCert), func(t *testing.T) {
				resp := respond(t, chain[0], tc.key, tc.hash, func(ts *timestamp.Timestamp) { ts.AddTSACertificate = withCert })
				ts, err := VerifyTimestampResponse(resp, strings.NewReader(message), opts)
				if tc.wantErr == "" && (err != nil || ts == nil) {
					t.Errorf("got %v, %v", ts, err)
				}
				if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr) || ts != nil) {
					t.Errorf("got %v, %v, want error %q", ts, err, tc.wantErr)
				}
			})
		}
	}
}
