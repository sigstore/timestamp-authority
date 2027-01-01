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

// Command timestamp-server is a timestamp authority that implements RFC 3161.
package main

import (
	"cmp"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sigstore/timestamp-authority/v3/internal/buildinfo"
	"github.com/sigstore/timestamp-authority/v3/internal/input"
	"github.com/sigstore/timestamp-authority/v3/pkg/server"
)

// listen is a variable so that tests can make it fail.
var listen = net.Listen

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	// The first signal starts the shutdown. After that, stop catching signals, so
	// that a second one ends the process right away.
	context.AfterFunc(ctx, stop)
	err := run(ctx, os.Args[1:])
	stop()
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		slog.Error("server failed", "error", err)
		os.Exit(1)
	}
}

// run serves the configured addresses until ctx is done, or prints the version.
func run(ctx context.Context, args []string) error {
	if slices.Equal(args, []string{"version"}) {
		version, commit, date := buildinfo.Get()
		fmt.Printf("GitVersion:    %s\nGitCommit:     %s\nBuildDate:     %s\nGoVersion:     %s\nPlatform:      %s/%s\n",
			version, commit, date, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return nil
	}
	var config server.Config
	flags := flag.NewFlagSet("timestamp-server", flag.ContinueOnError)
	httpAddr := flags.String("http-address", "", "`host:port` for unencrypted connections")
	httpsAddr := flags.String("https-address", "", "`host:port` for TLS connections")
	metricsAddr := flags.String("metrics-address", ":2112", "`host:port` for Prometheus metrics, or empty for none")
	tlsCert := flags.String("tls-certificate", "", "`file` with the TLS certificate")
	tlsKey := flags.String("tls-key", "", "`file` with the TLS private key")
	tlsCA := flags.String("tls-ca", "", "`file` with CA certificates. If set, TLS clients need a certificate from one of these CAs.")
	keyPath := flags.String("file-signer-key-path", "", "PEM `file` with the unencrypted timestamping key: ECDSA with P-384 or P-521, or ML-DSA")
	chainPath := flags.String("certificate-chain-path", "", "PEM `file` with the timestamping certificate chain, leaf first")
	flags.Func("timestamp-signer-hash", "`hash` to sign with: sha256, sha384 or sha512 (default sha512 for ML-DSA keys, else sha256)", func(s string) (err error) {
		config.Hash, err = input.ParseHash(s)
		return err
	})
	flags.Func("default-policy-oid", "policy `OID` for requests that don't ask for one (default is Sigstore's policy for the type of key)", func(s string) (err error) {
		config.DefaultPolicy, err = input.ParseOID(s)
		return err
	})
	flags.Func("accepted-policy-oids", "comma-separated policy `OIDs` that requests can ask for (default only the default policy)", func(s string) error {
		for oid := range strings.SplitSeq(s, ",") {
			parsed, err := input.ParseOID(oid)
			if err != nil {
				return err
			}
			config.AcceptedPolicies = append(config.AcceptedPolicies, parsed)
		}
		return nil
	})
	flags.BoolVar(&config.IncludeChain, "include-chain-in-response", false, "send the issuing certificates along with the leaf")
	flags.BoolVar(&config.AllowExtensions, "allow-custom-extensions", false, "copy extensions from requests into timestamps")
	flags.BoolVar(&config.Created, "use-http-201", false, "respond with HTTP status 201 instead of 200")
	flags.BoolVar(&config.PingOnly, "http-ping-only", false, "serve only /ping on unencrypted connections")
	flags.Usage = func() {
		fmt.Fprint(flags.Output(), "Usage:\n  timestamp-server [flags]\n  timestamp-server version\n\nFlags:\n")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	// Go stops parsing at the first argument that isn't a flag. Any flags after
	// it would be ignored.
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if *httpAddr == "" && *httpsAddr == "" {
		return errors.New("--http-address or --https-address is required")
	}
	if *httpsAddr == "" && cmp.Or(*tlsCert, *tlsKey, *tlsCA) != "" {
		return errors.New("--tls-certificate, --tls-key and --tls-ca only work with --https-address")
	}

	// This function is meant for TLS, but the key and chain files have the same
	// format.
	pair, err := tls.LoadX509KeyPair(*chainPath, *keyPath)
	if err != nil {
		return fmt.Errorf("loading --certificate-chain-path and --file-signer-key-path: %w", err)
	}
	config.Signer = pair.PrivateKey.(crypto.Signer)
	for _, der := range pair.Certificate {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		config.CertChain = append(config.CertChain, cert)
	}
	handler, err := server.New(config)
	if err != nil {
		return err
	}

	// Use a separate http.Server for each address. One that is already serving
	// plain HTTP doesn't enable HTTP/2 when it starts serving TLS.
	var servers []*http.Server
	failed := make(chan error, 3)
	serve := func(name, addr string, handler http.Handler, tlsConfig *tls.Config) error {
		if addr == "" {
			return nil
		}
		l, err := listen("tcp", addr)
		if err != nil {
			return err
		}
		srv := newHTTPServer(handler, tlsConfig)
		servers = append(servers, srv)
		slog.Info("serving", "endpoint", name, "address", l.Addr().String())
		go func() {
			if tlsConfig != nil {
				failed <- srv.ServeTLS(l, "", "")
			} else {
				failed <- srv.Serve(l)
			}
		}()
		return nil
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		// Stop them all at the same time. Otherwise, one slow request would keep
		// the other addresses open.
		var wg sync.WaitGroup
		for _, srv := range servers {
			wg.Go(func() {
				if err := srv.Shutdown(ctx); err != nil {
					slog.Warn("didn't shut down cleanly", "error", err)
				}
			})
		}
		wg.Wait()
	}()

	if *httpsAddr != "" {
		tlsConfig, err := loadTLS(*tlsCert, *tlsKey, *tlsCA)
		if err != nil {
			return err
		}
		if err := serve("https", *httpsAddr, handler, tlsConfig); err != nil {
			return err
		}
	}
	if err := serve("http", *httpAddr, handler, nil); err != nil {
		return err
	}
	if err := serve("metrics", *metricsAddr, handler.Metrics(), nil); err != nil {
		return err
	}
	select {
	case err := <-failed:
		// Log this now, because finishing the open requests can take a while.
		slog.Error("shutting down", "error", err)
		return err
	case <-ctx.Done():
		slog.Info("shutting down", "cause", context.Cause(ctx))
		return nil
	}
}

// newHTTPServer returns a server with timeouts, so that slow clients can't keep
// connections open forever, and a limit for the size of the request line and
// headers, because the path and user agent end up in the log.
func newHTTPServer(handler http.Handler, tlsConfig *tls.Config) *http.Server {
	return &http.Server{
		Handler:        handler,
		TLSConfig:      tlsConfig,
		ReadTimeout:    30 * time.Second,
		WriteTimeout:   30 * time.Second,
		IdleTimeout:    620 * time.Second, // longer than Google Cloud's load balancers keep connections
		MaxHeaderBytes: 16 << 10,
	}
}

func loadTLS(certPath, keyPath, caPath string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("loading --tls-certificate and --tls-key: %w", err)
	}
	config := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		// Go's defaults for TLS 1.2, without the older CBC cipher suites. This
		// list doesn't affect TLS 1.3.
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
	}
	if caPath != "" {
		pem, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("loading --tls-ca: %w", err)
		}
		config.ClientCAs = x509.NewCertPool()
		if !config.ClientCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("--tls-ca: no certificates in %s", caPath)
		}
		config.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return config, nil
}
