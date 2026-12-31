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

package main_test

// These tests build the server, run it as its own process and use it the way
// clients do: over the network, with Go code and with openssl and curl.

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"

	"github.com/sigstore/timestamp-authority/v3/internal/testcert"
	"github.com/sigstore/timestamp-authority/v3/pkg/verification"
)

const (
	timestampPath = "/api/v1/timestamp"
	certChainPath = "/api/v1/timestamp/certchain"
)

var binary string

// TestMain builds the server for the end-to-end tests. It runs for every test in
// this directory.
func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	os.Exit(func() int {
		dir, err := os.MkdirTemp("", "timestamp-server")
		if err != nil {
			panic(err)
		}
		defer os.RemoveAll(dir)
		binary = filepath.Join(dir, "timestamp-server")
		// Set the commit and date in the same way as GoReleaser.
		const buildinfo = "github.com/sigstore/timestamp-authority/v3/internal/buildinfo"
		ldflags := fmt.Sprintf("-X %[1]s.commit=test-commit -X %[1]s.date=test-date", buildinfo)
		if out, err := exec.Command("go", "build", "-buildvcs=false", "-ldflags", ldflags, "-o", binary, ".").CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "building the server: %v\n%s", err, out)
			return 1
		}
		return m.Run()
	}())
}

// server is a running server process.
type server struct {
	http, https, metrics string // addresses, with "localhost" as the host

	cmd  *exec.Cmd
	exit string        // how the process should end
	done chan struct{} // closed once the process has exited and logs is complete
	logs []map[string]any
}

// start runs the server on free ports, with metrics, and waits until it is
// ready. The test fails if the server doesn't stop cleanly when the test ends.
func start(t *testing.T, args ...string) *server {
	t.Helper()
	s := &server{cmd: exec.Command(binary, append(args, "--metrics-address", "localhost:0")...), exit: "exit status 0", done: make(chan struct{})}
	stderr, err := s.cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	go func() {
		defer close(s.done)
		for lines := bufio.NewScanner(stderr); lines.Scan(); {
			var entry map[string]any
			if err := json.Unmarshal(lines.Bytes(), &entry); err != nil {
				t.Errorf("log line isn't JSON: %s", lines.Text())
				continue
			}
			s.logs = append(s.logs, entry)
			if entry["msg"] != "serving" {
				continue
			}
			_, port, _ := net.SplitHostPort(entry["address"].(string))
			switch addr := net.JoinHostPort("localhost", port); entry["endpoint"] {
			case "http":
				s.http = addr
			case "https":
				s.https = addr
			case "metrics": // the last one to start
				s.metrics = addr
				close(ready)
			}
		}
		s.cmd.Wait() //nolint:errcheck // stop checks how it exited
	}()
	t.Cleanup(func() { s.stop(t) })
	select {
	case <-ready:
	case <-s.done:
		t.Fatalf("the server exited: %v", s.logs)
	case <-time.After(20 * time.Second):
		t.Fatal("the server didn't start")
	}
	return s
}

// stop asks the server to exit and checks that it does.
func (s *server) stop(t *testing.T) {
	t.Helper()
	s.cmd.Process.Signal(syscall.SIGTERM) //nolint:errcheck // fails if it has exited
	s.wait(t)
}

// wait checks how the server exits. After that, s.logs is complete.
func (s *server) wait(t *testing.T) {
	t.Helper()
	select {
	case <-s.done:
	case <-time.After(20 * time.Second):
		s.cmd.Process.Kill() //nolint:errcheck
		t.Fatal("the server didn't stop")
	}
	if got := s.cmd.ProcessState.String(); got != s.exit {
		t.Errorf("the server ended with %q, want %q: %v", got, s.exit, s.logs)
	}
}

// waitClosed waits until the server refuses new connections on every address.
func (s *server) waitClosed(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for _, addr := range []string{s.https, s.http, s.metrics} {
		for ; addr != ""; time.Sleep(10 * time.Millisecond) {
			c, err := net.Dial("tcp", addr)
			if err != nil {
				break
			}
			c.Close()
			if time.Now().After(deadline) {
				t.Fatalf("%s still accepts connections", addr)
			}
		}
	}
}

// signer is a timestamping key with its chain, in memory and in files.
type signer struct {
	chain              []*x509.Certificate
	flags              []string
	rootPath, tsaPath  string
	intermediatePath   string
	chainPath, keyPath string
}

func newSigner(t *testing.T, key crypto.Signer) signer {
	t.Helper()
	s := signer{chain: testcert.Chain(t, key)}
	s.chainPath, s.keyPath = testcert.Write(t, key, s.chain...)
	s.tsaPath, _ = testcert.Write(t, key, s.chain[0])
	s.intermediatePath, _ = testcert.Write(t, key, s.chain[1])
	s.rootPath, _ = testcert.Write(t, key, s.chain[2])
	s.flags = []string{"--file-signer-key-path", s.keyPath, "--certificate-chain-path", s.chainPath}
	return s
}

func request(t *testing.T, method, url, contentType string, body []byte) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, got
}

// TestE2ETimestamp gets timestamps for every type of key and verifies them.
func TestE2ETimestamp(t *testing.T) {
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	const artifact = "an artifact"
	digest := sha256.Sum256([]byte(artifact))
	nonce := big.NewInt(1234)
	asDER, err := timestamp.CreateRequest(strings.NewReader(artifact), &timestamp.RequestOptions{Hash: crypto.SHA256, Certificates: true, Nonce: nonce})
	if err != nil {
		t.Fatal(err)
	}
	extended, err := (&timestamp.Request{HashAlgorithm: crypto.SHA256, HashedMessage: digest[:], ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3}}}}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	asJSON := fmt.Appendf(nil, `{"artifactHash":%q,"hashAlgorithm":"sha256","certificates":true,"nonce":%v}`, base64.StdEncoding.EncodeToString(digest[:]), nonce)

	for name, key := range map[string]crypto.Signer{
		"ECDSA P-384": testcert.ECDSA(t), "ECDSA P-521": p521, "ML-DSA": testcert.MLDSA(t),
	} {
		t.Run(name, func(t *testing.T) {
			tsa := newSigner(t, key)
			s := start(t, append(tsa.flags, "--http-address", "localhost:0")...)
			status, _, chain := request(t, "GET", "http://"+s.http+certChainPath, "", nil)
			if want, _ := os.ReadFile(tsa.chainPath); status != http.StatusOK || !bytes.Equal(chain, want) {
				t.Errorf("certificate chain: got %d %s", status, chain)
			}
			if status, header, resp := request(t, "POST", "http://"+s.http+timestampPath, "application/timestamp-query", extended); status != http.StatusBadRequest || header.Get("Content-Type") != "application/timestamp-reply" {
				t.Errorf("request with an extension: got %d %v %q", status, header, resp)
			} else if _, err := timestamp.ParseResponse(resp); err == nil || !strings.Contains(err.Error(), "requested extensions are not supported") {
				t.Errorf("request with an extension: got error %v", err)
			}
			for contentType, body := range map[string][]byte{"application/timestamp-query": asDER, "application/json": asJSON} {
				status, header, resp := request(t, "POST", "http://"+s.http+timestampPath, contentType, body)
				if status != http.StatusOK || header.Get("Content-Type") != "application/timestamp-reply" {
					t.Fatalf("%s: got %d %v %s", contentType, status, header, resp)
				}
				ts, err := verification.VerifyTimestampResponse(resp, strings.NewReader(artifact), verification.VerifyOpts{
					Intermediates: tsa.chain[1:2], Roots: tsa.chain[2:], Nonce: nonce,
				})
				if err != nil {
					t.Fatalf("%s: verifying: %v", contentType, err)
				}
				if len(ts.Certificates) != 1 {
					t.Errorf("%s: got %d certificates, want the leaf alone", contentType, len(ts.Certificates))
				}
				if age := time.Since(ts.Time); age < 0 || age > 10*time.Second {
					t.Errorf("%s: the timestamp is %v old", contentType, age)
				}
			}
		})
	}
}

// tool runs a command that the test needs. Where CI is set, as it is in GitHub
// Actions, the test fails if the command isn't installed. LibreSSL, which is the
// openssl command on macOS, doesn't count, because some of its options differ.
func tool(t *testing.T, name string, args ...string) (string, error) {
	t.Helper()
	_, err := exec.LookPath(name)
	if err == nil && name == "openssl" {
		if version, _ := exec.Command(name, "version").Output(); !bytes.HasPrefix(version, []byte("OpenSSL ")) {
			err = fmt.Errorf("this test needs OpenSSL, but the openssl command is %q", version)
		}
	}
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal(err)
		}
		t.Skip(err)
	}
	out, err := exec.CommandContext(t.Context(), name, args...).CombinedOutput()
	return string(out), err
}

func mustRun(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := tool(t, name, args...)
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return out
}

// files returns a function that names files in a new directory, and an artifact in it.
func files(t *testing.T) (path func(string) string, artifact string) {
	t.Helper()
	dir := t.TempDir()
	path = func(name string) string { return filepath.Join(dir, name) }
	if err := os.WriteFile(path("artifact"), []byte("an artifact"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, path("artifact")
}

// TestE2EOpenSSL requests, fetches, inspects and verifies timestamps with openssl
// and curl alone.
func TestE2EOpenSSL(t *testing.T) {
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	for name, key := range map[string]crypto.Signer{"P-384": testcert.ECDSA(t), "P-521": p521} {
		t.Run(name, func(t *testing.T) {
			tsa := newSigner(t, key)
			s := start(t, append(tsa.flags, "--http-address", "localhost:0")...)
			path, artifact := files(t)
			query, reply, chain := path("request.tsq"), path("response.tsr"), path("chain.pem")
			fetch := func() {
				mustRun(t, "curl", "--silent", "--show-error", "--noproxy", "localhost", "--header", "Content-Type: application/timestamp-query",
					"--data-binary", "@"+query, "--output", reply, "http://"+s.http+timestampPath)
			}

			mustRun(t, "openssl", "ts", "-query", "-data", artifact, "-sha256", "-cert", "-out", query)
			fetch()
			mustRun(t, "curl", "--fail", "--silent", "--show-error", "--noproxy", "localhost", "--output", chain, "http://"+s.http+certChainPath)
			text := mustRun(t, "openssl", "ts", "-reply", "-in", reply, "-text")
			for _, want := range []string{"Status: Granted.", "Policy OID: 1.3.6.1.4.1.57264.2\n", "Hash Algorithm: sha256", "Accuracy: 0x01 seconds"} {
				if !strings.Contains(text, want) {
					t.Errorf("missing %q in\n%s", want, text)
				}
			}
			verify := []string{"ts", "-verify", "-in", reply, "-CAfile", tsa.rootPath, "-untrusted", chain}
			mustRun(t, "openssl", append(verify, "-queryfile", query)...) // checks the nonce, too
			mustRun(t, "openssl", append(verify, "-data", artifact)...)
			if out, err := tool(t, "openssl", append(verify, "-data", query)...); err == nil || !strings.Contains(out, "message imprint mismatch") {
				t.Errorf("verifying another file: got %v\n%s", err, out)
			}
			if out, err := tool(t, "openssl", "ts", "-verify", "-in", reply, "-data", artifact, "-CAfile", tsa.tsaPath); err == nil {
				t.Errorf("verifying with another root: got\n%s", out)
			}

			for _, tc := range []struct{ option, value, failure string }{
				{"-sha1", "", "unrecognized or unsupported algorithm identifier"},
				{"-tspolicy", "1.2.3", "the requested TSA policy is not supported by the TSA"},
			} {
				args := []string{"ts", "-query", "-data", artifact, "-out", query, tc.option}
				if tc.value != "" {
					args = append(args, tc.value)
				}
				mustRun(t, "openssl", args...)
				fetch()
				text := mustRun(t, "openssl", "ts", "-reply", "-in", reply, "-text")
				if !strings.Contains(text, "Status: Rejected.") || !strings.Contains(text, "Failure info: "+tc.failure) {
					t.Errorf("%s: got\n%s", tc.option, text)
				}
			}

			// Without -cert, the response has no certificate, so openssl uses the
			// one from the chain.
			mustRun(t, "openssl", "ts", "-query", "-data", artifact, "-sha512", "-no_nonce", "-out", query)
			fetch()
			mustRun(t, "openssl", append(verify, "-data", artifact)...)
		})
	}
}

// TestE2EMutualTLS uses a server that accepts only TLS clients with a certificate,
// then checks its metrics.
func TestE2EMutualTLS(t *testing.T) {
	ca := testcert.CA(t, "TLS CA", testcert.ECDSA(t))
	caPath, _ := testcert.Write(t, ca.Key, ca.Cert)
	issue := func(edit func(*x509.Certificate)) (certPath, keyPath string) {
		pair := testcert.New(t, ca, testcert.ECDSA(t), &x509.Certificate{}, edit)
		return testcert.Write(t, pair.Key, pair.Cert)
	}
	serverCert, serverKey := issue(func(c *x509.Certificate) { c.DNSNames = []string{"localhost"} })
	clientCert, clientKey := issue(func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} })
	tsa := newSigner(t, testcert.ECDSA(t))
	s := start(t, append(tsa.flags, "--http-address", "localhost:0", "--http-ping-only", "--https-address", "localhost:0",
		"--tls-certificate", serverCert, "--tls-key", serverKey, "--tls-ca", caPath)...)

	path, artifact := files(t)
	query, reply := path("request.tsq"), path("response.tsr")
	mustRun(t, "openssl", "ts", "-query", "-data", artifact, "-sha256", "-cert", "-out", query)
	fetch := []string{
		"--fail", "--silent", "--show-error", "--noproxy", "localhost", "--cacert", caPath, "--header", "Content-Type: application/timestamp-query",
		"--data-binary", "@" + query, "--output", reply, "https://" + s.https + timestampPath,
	}
	if out, err := tool(t, "curl", fetch...); err == nil {
		t.Errorf("without a client certificate: got\n%s", out)
	}
	mustRun(t, "curl", append(fetch, "--cert", clientCert, "--key", clientKey)...)
	mustRun(t, "openssl", "ts", "-verify", "-in", reply, "-queryfile", query, "-CAfile", tsa.rootPath, "-untrusted", tsa.intermediatePath)

	if status, _, body := request(t, "GET", "http://"+s.http+"/ping", "", nil); status != http.StatusOK || string(body) != "." {
		t.Errorf("ping without TLS: got %d %s", status, body)
	}
	if status, _, body := request(t, "GET", "http://"+s.http+certChainPath, "", nil); status != http.StatusNotFound {
		t.Errorf("certificate chain without TLS: got %d %s", status, body)
	}

	_, _, metrics := request(t, "GET", "http://"+s.metrics+"/metrics", "", nil)
	for _, want := range []string{
		`timestamp_authority_http_requests_total{code="200",method="POST",path="/api/v1/timestamp"} 1`,
		`timestamp_authority_http_requests_total{code="200",method="GET",path="/ping"} 1`,
		`timestamp_authority_http_requests_total{code="404",method="GET",path="/api/v1/timestamp/certchain"} 1`,
		`timestamp_authority_build_info{build_date="test-date",goversion="`,
		`revision="test-commit"`,
		"timestamp_authority_certificate_valid_days_remaining 0.99",
	} {
		if !strings.Contains(string(metrics), want) {
			t.Errorf("missing %s in\n%s", want, metrics)
		}
	}
}

// TestE2ETLS checks which client certificates the server accepts.
func TestE2ETLS(t *testing.T) {
	ca, otherCA := testcert.CA(t, "TLS CA", testcert.ECDSA(t)), testcert.CA(t, "another CA", testcert.ECDSA(t))
	serverCert := testcert.New(t, ca, testcert.ECDSA(t), &x509.Certificate{DNSNames: []string{"localhost"}})
	certPath, keyPath := testcert.Write(t, serverCert.Key, serverCert.Cert)
	caPath, _ := testcert.Write(t, ca.Key, ca.Cert)
	s := start(t, append(newSigner(t, testcert.ECDSA(t)).flags, "--https-address", "localhost:0",
		"--tls-certificate", certPath, "--tls-key", keyPath, "--tls-ca", caPath)...)

	client := func(issuer testcert.Pair, usage x509.ExtKeyUsage, edits ...func(*x509.Certificate)) *testcert.Pair {
		pair := testcert.New(t, issuer, testcert.ECDSA(t), &x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{usage}}, edits...)
		return &pair
	}
	valid := client(ca, x509.ExtKeyUsageClientAuth)
	expired := client(ca, x509.ExtKeyUsageClientAuth, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) })
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	for _, tc := range []struct {
		name       string
		cert       *testcert.Pair
		maxVersion uint16
		accepted   bool
	}{
		{"client certificate", valid, 0, true},
		{"client certificate over TLS 1.2", valid, tls.VersionTLS12, true},
		{"no client certificate", nil, 0, false},
		{"no client certificate over TLS 1.2", nil, tls.VersionTLS12, false},
		{"client certificate from another CA", client(otherCA, x509.ExtKeyUsageClientAuth), 0, false},
		{"expired client certificate", expired, 0, false},
		{"certificate for servers only", client(ca, x509.ExtKeyUsageServerAuth), 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := &tls.Config{RootCAs: roots, MaxVersion: tc.maxVersion}
			if tc.cert != nil {
				// Send the certificate even if the server doesn't list its issuer.
				config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
					return &tls.Certificate{Certificate: [][]byte{tc.cert.Cert.Raw}, PrivateKey: tc.cert.Key}, nil
				}
			}
			transport := &http.Transport{TLSClientConfig: config, ForceAttemptHTTP2: true}
			defer transport.CloseIdleConnections()
			resp, err := (&http.Client{Transport: transport}).Get("https://" + s.https + certChainPath)
			if err != nil {
				if tc.accepted {
					t.Error(err)
				}
				return
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if !tc.accepted {
				t.Fatalf("got status %d", resp.StatusCode)
			}
			if err != nil || resp.StatusCode != http.StatusOK || !bytes.HasPrefix(body, []byte("-----BEGIN CERTIFICATE")) {
				t.Errorf("got %d %s, %v", resp.StatusCode, body, err)
			}
			if resp.ProtoMajor != 2 {
				t.Errorf("got %s, want HTTP/2", resp.Proto)
			}
		})
	}
}

// TestE2ECipherSuites connects over TLS 1.2 with one cipher suite at a time. The
// server has to refuse the CBC ones. TestTLSSettings covers the cipher suites that
// Go considers insecure.
func TestE2ECipherSuites(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tsa := newSigner(t, testcert.ECDSA(t))
	for keyType, key := range map[string]crypto.Signer{"ECDSA": testcert.ECDSA(t), "RSA": rsaKey} {
		ca := testcert.CA(t, "TLS CA", testcert.ECDSA(t))
		pair := testcert.New(t, ca, key, &x509.Certificate{DNSNames: []string{"localhost"}})
		certPath, keyPath := testcert.Write(t, pair.Key, pair.Cert)
		s := start(t, append(tsa.flags, "--https-address", "localhost:0", "--tls-certificate", certPath, "--tls-key", keyPath)...)
		roots := x509.NewCertPool()
		roots.AddCert(ca.Cert)
		for _, suite := range tls.CipherSuites() {
			if !slices.Contains(suite.SupportedVersions, tls.VersionTLS12) {
				continue
			}
			want := !strings.Contains(suite.Name, "_CBC_") && strings.Contains(suite.Name, "_"+keyType+"_")
			conn, err := tls.Dial("tcp", s.https, &tls.Config{RootCAs: roots, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{suite.ID}})
			if err == nil {
				conn.Close()
			}
			if got := err == nil; got != want {
				t.Errorf("%s with an %s certificate: got %t, want %t (%v)", suite.Name, keyType, got, want, err)
			}
		}
	}
}

// TestE2EOptions turns on everything that changes a timestamp.
func TestE2EOptions(t *testing.T) {
	tsa := newSigner(t, testcert.ECDSA(t))
	s := start(t, append(tsa.flags, "--http-address", "localhost:0", "--use-http-201", "--include-chain-in-response", "--allow-custom-extensions",
		"--default-policy-oid", "1.2.3.4", "--accepted-policy-oids", "1.2.3.4,1.2.3.5", "--timestamp-signer-hash", "sha512")...)
	path, artifact := files(t)
	query, reply := path("request.tsq"), path("response.tsr")
	for policy, args := range map[string][]string{"1.2.3.4": nil, "1.2.3.5": {"-tspolicy", "1.2.3.5"}, "": {"-tspolicy", "1.2.3.6"}} {
		mustRun(t, "openssl", append([]string{"ts", "-query", "-data", artifact, "-sha256", "-cert", "-out", query}, args...)...)
		body, err := os.ReadFile(query)
		if err != nil {
			t.Fatal(err)
		}
		status, _, resp := request(t, "POST", "http://"+s.http+timestampPath, "application/timestamp-query", body)
		if policy == "" {
			if status != http.StatusBadRequest || !strings.Contains(string(resp), "unaccepted policy") {
				t.Errorf("policy that isn't accepted: got %d %s", status, resp)
			}
			continue
		}
		if status != http.StatusCreated {
			t.Errorf("got %d %s", status, resp)
		}
		if err := os.WriteFile(reply, resp, 0o600); err != nil {
			t.Fatal(err)
		}
		if text := mustRun(t, "openssl", "ts", "-reply", "-in", reply, "-text"); !strings.Contains(text, "Policy OID: "+policy+"\n") {
			t.Errorf("want policy %s in\n%s", policy, text)
		}
		// The response includes the intermediate, so the client only needs the root.
		mustRun(t, "openssl", "ts", "-verify", "-in", reply, "-queryfile", query, "-CAfile", tsa.rootPath)
	}

	extension := pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3}, Value: []byte("x")}
	body, err := (&timestamp.Request{HashAlgorithm: crypto.SHA256, HashedMessage: make([]byte, 32), ExtraExtensions: []pkix.Extension{extension}}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	_, _, resp := request(t, "POST", "http://"+s.http+timestampPath, "application/timestamp-query", body)
	ts, err := timestamp.ParseResponse(resp)
	if err != nil {
		t.Fatal(err)
	}
	if len(ts.Extensions) != 1 || !reflect.DeepEqual(ts.Extensions[0], extension) {
		t.Errorf("got extensions %v, want %v", ts.Extensions, extension)
	}
	token, err := pkcs7.Parse(ts.RawToken)
	if err != nil {
		t.Fatal(err)
	}
	if got := token.Signers[0].DigestAlgorithm.Algorithm; !got.Equal(pkcs7.OIDDigestAlgorithmSHA512) {
		t.Errorf("signed with the hash algorithm %v, want SHA-512", got)
	}
}

// TestE2EHeaderLimit checks that the server doesn't accept, repeat or log very
// long paths and headers.
func TestE2EHeaderLimit(t *testing.T) {
	s := start(t, append(newSigner(t, testcert.ECDSA(t)).flags, "--http-address", "localhost:0")...)
	for _, tc := range []struct{ size, status int }{{8 << 10, http.StatusNotFound}, {32 << 10, http.StatusRequestHeaderFieldsTooLarge}} {
		long := strings.Repeat("x", tc.size)
		if status, _, body := request(t, "GET", "http://"+s.http+"/"+long, "", nil); status != tc.status || len(body) > 10<<10 {
			t.Errorf("path of %d bytes: got status %d and %d bytes, want %d", tc.size, status, len(body), tc.status)
		}
		if status, _, _ := request(t, "GET", "http://"+s.http+"/", long, nil); status != tc.status {
			t.Errorf("header of %d bytes: got status %d, want %d", tc.size, status, tc.status)
		}
	}
	s.stop(t)
	for _, entry := range s.logs {
		if path, _ := entry["path"].(string); len(path) > 10<<10 {
			t.Errorf("the log has a path of %d bytes", len(path))
		}
	}
}

// startRequest sends the headers of a timestamp request, and returns once the
// server waits for the body.
func startRequest(t *testing.T, conn net.Conn, bodySize int) *bufio.Reader {
	t.Helper()
	conn.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
	fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/timestamp-query\r\nContent-Length: %d\r\nExpect: 100-continue\r\n\r\n", timestampPath, bodySize)
	// The server asks for the body once the handler wants to read it.
	r := bufio.NewReader(conn)
	if line, err := r.ReadString('\n'); err != nil || !strings.Contains(line, "100 Continue") {
		t.Fatalf("got %q, %v", line, err)
	}
	r.ReadString('\n') //nolint:errcheck // the empty line after it
	return r
}

// TestE2EShutdown stops the server in the middle of a TLS request. The server has
// to finish that request, but refuse new connections on every address right away.
func TestE2EShutdown(t *testing.T) {
	ca := testcert.CA(t, "TLS CA", testcert.ECDSA(t))
	tlsCert := testcert.New(t, ca, testcert.ECDSA(t), &x509.Certificate{DNSNames: []string{"localhost"}})
	tlsCertPath, tlsKeyPath := testcert.Write(t, tlsCert.Key, tlsCert.Cert)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	tsa := newSigner(t, testcert.ECDSA(t))
	body, err := timestamp.CreateRequest(strings.NewReader("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, sig := range []os.Signal{syscall.SIGTERM, syscall.SIGINT} {
		t.Run(sig.String(), func(t *testing.T) {
			s := start(t, append(tsa.flags, "--http-address", "localhost:0", "--https-address", "localhost:0",
				"--tls-certificate", tlsCertPath, "--tls-key", tlsKeyPath)...)
			conn, err := tls.Dial("tcp", s.https, &tls.Config{RootCAs: roots})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			r := startRequest(t, conn, len(body))
			if err := s.cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			s.waitClosed(t)
			time.Sleep(100 * time.Millisecond) // the server has to wait for slow requests
			if _, err := conn.Write(body); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(r, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if der, err := io.ReadAll(resp.Body); err != nil || resp.StatusCode != http.StatusOK {
				t.Errorf("got %d %s, %v", resp.StatusCode, der, err)
			} else if _, err := timestamp.ParseResponse(der); err != nil {
				t.Error(err)
			}
			s.wait(t)
		})
	}
}

// TestE2ESecondSignal stops the server during a request that doesn't end. The
// server has to wait for it after the first signal, but not after the second one.
func TestE2ESecondSignal(t *testing.T) {
	s := start(t, append(newSigner(t, testcert.ECDSA(t)).flags, "--http-address", "localhost:0")...)
	conn, err := net.Dial("tcp", s.http)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	startRequest(t, conn, 100)
	if err := s.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	s.waitClosed(t)
	select {
	case <-s.done:
		t.Fatal("the server didn't wait for the request")
	case <-time.After(100 * time.Millisecond):
	}
	s.exit = "signal: terminated"
	second := time.Now()
	s.stop(t)
	if waited := time.Since(second); waited > 5*time.Second {
		t.Errorf("the server took %v to exit after the second signal", waited)
	}
}

func TestE2EExitCodes(t *testing.T) {
	tsa := newSigner(t, testcert.ECDSA(t))
	other := newSigner(t, testcert.ECDSA(t))
	for name, tc := range map[string]struct {
		args []string
		code int
		want string // in the output
	}{
		"help":                {[]string{"--help"}, 0, "-file-signer-key-path"},
		"version":             {[]string{"version"}, 0, "GitVersion:    (devel)\nGitCommit:     test-commit\nBuildDate:     test-date\nGoVersion:     " + runtime.Version()},
		"version with flags":  {[]string{"version", "--http-address=localhost:0"}, 1, "unexpected argument"},
		"no flags":            {nil, 1, `"error":"--http-address or --https-address is required"`},
		"unknown flag":        {[]string{"--port=3000"}, 1, "flag provided but not defined"},
		"another chain's key": {append(slices.Clone(tsa.flags), "--http-address", "localhost:0", "--file-signer-key-path", other.keyPath), 1, "does not match"},
	} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), binary, tc.args...)
			out, _ := cmd.CombinedOutput()
			if got := cmd.ProcessState.ExitCode(); got != tc.code || !strings.Contains(string(out), tc.want) {
				t.Errorf("got exit code %d, want %d and %q in\n%s", got, tc.code, tc.want, out)
			}
		})
	}
}
