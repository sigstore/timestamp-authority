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

package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/timestamp-authority/v3/internal/testcert"
)

// signerFlags returns the flags for a new timestamping key and chain.
func signerFlags(t *testing.T) []string {
	t.Helper()
	key := testcert.ECDSA(t)
	chainPath, keyPath := testcert.Write(t, key, testcert.Chain(t, key)...)
	return []string{"--certificate-chain-path", chainPath, "--file-signer-key-path", keyPath}
}

func TestKeyFormats(t *testing.T) {
	ecdsaKey := testcert.ECDSA(t)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	sec1, err := x509.MarshalECPrivateKey(ecdsaKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	pkcs8 := func(key crypto.Signer) *pem.Block {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	}
	mldsaKey := testcert.MLDSA(t)
	// This context is already done, so run stops right after checking the flags.
	ctx, stop := context.WithCancel(t.Context())
	stop()
	for _, tc := range []struct {
		name    string
		key     crypto.Signer
		block   *pem.Block
		wantErr string
	}{
		{"PKCS #8 ECDSA", ecdsaKey, pkcs8(ecdsaKey), ""},
		{"PKCS #8 ML-DSA", mldsaKey, pkcs8(mldsaKey), ""},
		{"PKCS #8 RSA", rsaKey, pkcs8(rsaKey), "timestamping key must be"},
		{"SEC 1", ecdsaKey, &pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1}, ""},
		{"encrypted PKCS #8", ecdsaKey, &pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte("x")}, "--file-signer-key-path"},
		{"encrypted Sigstore key", ecdsaKey, &pem.Block{Type: "ENCRYPTED SIGSTORE PRIVATE KEY", Bytes: []byte("{}")}, "--file-signer-key-path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chainPath, _ := testcert.Write(t, tc.key, testcert.Chain(t, tc.key)...)
			err := run(ctx, []string{"--http-address", "localhost:0", "--metrics-address", "",
				"--certificate-chain-path", chainPath, "--file-signer-key-path", testcert.WritePEM(t, tc.block)})
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("got error %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestRunRejects(t *testing.T) {
	taken, err := net.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	certPath, keyPath := testcert.Write(t, testcert.ECDSA(t), testcert.CA(t, "unrelated", testcert.ECDSA(t)).Cert)
	tlsCert := testcert.CA(t, "TLS", testcert.ECDSA(t))
	tlsCertPath, tlsKeyPath := testcert.Write(t, tlsCert.Key, tlsCert.Cert)
	badCA := testcert.WritePEM(t, &pem.Block{Type: "OTHER", Bytes: []byte("x")})
	untrusted := testcert.ECDSA(t)
	withoutEKU, withoutEKUKey := testcert.Write(t, untrusted, testcert.Chain(t, untrusted, func(c *x509.Certificate) { c.ExtraExtensions = nil })...)

	malformedChain, malformedChainKey := testcert.Write(t, tlsCert.Key, tlsCert.Cert, &x509.Certificate{Raw: []byte("x")})

	signer := signerFlags(t)
	http := append(slices.Clone(signer), "--http-address", "localhost:0", "--metrics-address", "")
	https := append(slices.Clone(signer), "--https-address", "localhost:0", "--metrics-address", "")
	for _, tc := range []struct {
		name    string
		base    []string
		args    []string
		wantErr string
	}{
		{"no address", signer, nil, "--http-address or --https-address is required"},
		{"no key", nil, []string{"--http-address", "localhost:0"}, "--certificate-chain-path and --file-signer-key-path"},
		{"key for another certificate", http, []string{"--certificate-chain-path", certPath, "--file-signer-key-path", keyPath}, "does not match"},
		{"certificate for something else", http, []string{"--certificate-chain-path", withoutEKU, "--file-signer-key-path", withoutEKUKey}, "EKU"},
		{"malformed certificate in the chain", http, []string{"--certificate-chain-path", malformedChain, "--file-signer-key-path", malformedChainKey}, "x509: malformed"},
		{"unknown flag", http, []string{"--port", "3000"}, "not defined: -port"},
		{"subcommand", nil, append([]string{"serve"}, http...), `unexpected argument "serve"`},
		{"trailing argument", http, []string{"x"}, `unexpected argument "x"`},
		{"value for a switch", https, []string{"--http-ping-only", "true", "--tls-ca", tlsCertPath}, `unexpected argument "true"`},
		{"malformed default policy", http, []string{"--default-policy-oid", "x"}, "invalid policy OID"},
		{"malformed accepted policy", http, []string{"--accepted-policy-oids", "1.2.3,x"}, "invalid policy OID"},
		{"post-quantum policy", http, []string{"--accepted-policy-oids", "1.2.3,1.3.6.1.4.1.57264.2.1"}, "not for this type of key"},
		{"SHA-1", http, []string{"--timestamp-signer-hash", "sha1"}, "weak hash algorithm"},
		{"unknown hash", http, []string{"--timestamp-signer-hash", "md5"}, "unsupported hash algorithm"},
		{"TLS certificate without an HTTPS address", http, []string{"--tls-certificate", tlsCertPath}, "only work with --https-address"},
		{"TLS key without an HTTPS address", http, []string{"--tls-key", tlsKeyPath}, "only work with --https-address"},
		{"client CA without an HTTPS address", http, []string{"--tls-ca", tlsCertPath}, "only work with --https-address"},
		{"HTTPS without a certificate", https, nil, "--tls-certificate and --tls-key"},
		{"HTTPS with a missing CA file", https, []string{"--tls-certificate", tlsCertPath, "--tls-key", tlsKeyPath, "--tls-ca", "missing"}, "--tls-ca"},
		{"HTTPS with an empty CA file", https, []string{"--tls-certificate", tlsCertPath, "--tls-key", tlsKeyPath, "--tls-ca", badCA}, "no certificates in"},
		{"HTTP address in use", http, []string{"--http-address", taken.Addr().String()}, "in use"},
		{"HTTPS address in use", https, []string{"--tls-certificate", tlsCertPath, "--tls-key", tlsKeyPath, "--https-address", taken.Addr().String()}, "in use"},
		{"metrics address in use", http, []string{"--metrics-address", taken.Addr().String()}, "in use"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
			defer stop()
			if err := run(ctx, append(slices.Clone(tc.base), tc.args...)); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("got error %v, want %q", err, tc.wantErr)
			}
		})
	}
	if err := run(t.Context(), []string{"--help"}); !errors.Is(err, flag.ErrHelp) {
		t.Errorf("--help: got error %v", err)
	}
}

// failingListener stands for a socket that breaks after the server has started.
type failingListener struct{ net.Listener }

func (failingListener) Accept() (net.Conn, error) { return nil, errors.New("accept failed") }

func TestListenerFails(t *testing.T) {
	listen = func(network, addr string) (net.Listener, error) {
		l, err := net.Listen(network, addr)
		return failingListener{l}, err
	}
	defer func() { listen = net.Listen }()
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	err := run(ctx, append(signerFlags(t), "--http-address", "localhost:0", "--metrics-address", ""))
	if err == nil || err.Error() != "accept failed" {
		t.Errorf("got error %v, want the listener's error", err)
	}
}

// The server must only listen on the addresses that are set.
func TestAddresses(t *testing.T) {
	var got []string
	listen = func(network, addr string) (net.Listener, error) {
		got = append(got, addr)
		return net.Listen(network, addr)
	}
	defer func() { listen = net.Listen }()
	tlsCert := testcert.CA(t, "TLS", testcert.ECDSA(t))
	certPath, keyPath := testcert.Write(t, tlsCert.Key, tlsCert.Cert)
	signer := signerFlags(t)
	ctx, stop := context.WithCancel(t.Context())
	stop() // run returns as soon as it has started the servers
	const http, https, metrics = "localhost:0", "127.0.0.1:0", ":0"
	for _, tc := range []struct{ args, want []string }{
		{[]string{"--http-address", http, "--metrics-address="}, []string{http}},
		{[]string{"--https-address", https, "--metrics-address="}, []string{https}},
		{[]string{"--http-address", http, "--metrics-address", metrics}, []string{http, metrics}},
	} {
		got = nil
		args := append(slices.Clone(signer), tc.args...)
		if slices.Contains(tc.args, "--https-address") {
			args = append(args, "--tls-certificate", certPath, "--tls-key", keyPath)
		}
		if err := run(ctx, args); err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%v: listened on %v, want %v (error %v)", tc.args, got, tc.want, err)
		}
	}
}

// TestTLSSettings looks at the settings instead of connecting with an old TLS
// version or an insecure cipher suite, because CodeQL reports clients that allow
// those, even in tests.
func TestTLSSettings(t *testing.T) {
	cert := testcert.CA(t, "TLS", testcert.ECDSA(t))
	certPath, keyPath := testcert.Write(t, cert.Key, cert.Cert)
	config, err := loadTLS(certPath, keyPath, "")
	if err != nil {
		t.Fatal(err)
	}
	if config.MinVersion != tls.VersionTLS12 {
		t.Errorf("got minimum version %s, want TLS 1.2", tls.VersionName(config.MinVersion))
	}
	// Go would use its own list if this one were empty.
	if len(config.CipherSuites) == 0 {
		t.Error("no cipher suites set")
	}
	for _, suite := range tls.InsecureCipherSuites() {
		if slices.Contains(config.CipherSuites, suite.ID) {
			t.Errorf("allows %s", suite.Name)
		}
	}
}

func TestTimeouts(t *testing.T) {
	srv := newHTTPServer(nil, nil)
	if srv.ReadTimeout != 30*time.Second || srv.WriteTimeout != 30*time.Second || srv.IdleTimeout != 620*time.Second {
		t.Errorf("got read %v, write %v, idle %v", srv.ReadTimeout, srv.WriteTimeout, srv.IdleTimeout)
	}
}
