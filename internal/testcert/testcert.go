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

// Package testcert makes keys and certificates for tests.
package testcert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Pair is a certificate and its key.
type Pair struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

// ECDSA returns a new P-384 key.
func ECDSA(t testing.TB) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// MLDSA returns a new ML-DSA-65 key.
func MLDSA(t testing.TB) crypto.Signer {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// Chain returns a timestamping certificate for key, its intermediate and its
// root. The CAs use ML-DSA keys if key does, and P-384 keys otherwise.
// Edits change the template of the timestamping certificate.
func Chain(t testing.TB, key crypto.Signer, edits ...func(*x509.Certificate)) []*x509.Certificate {
	t.Helper()
	newKey := ECDSA
	if _, ok := key.Public().(*mldsa.PublicKey); ok {
		newKey = MLDSA
	}
	root := CA(t, "root", newKey(t))
	intermediate := Intermediate(t, root, newKey(t))
	return []*x509.Certificate{TSA(t, intermediate, key, edits...), intermediate.Cert, root.Cert}
}

// CA returns a self-signed CA.
func CA(t testing.TB, name string, key crypto.Signer) Pair {
	t.Helper()
	template := &x509.Certificate{Subject: pkix.Name{CommonName: name}, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	return New(t, Pair{template, key}, key, template)
}

// Intermediate returns a CA that may only issue timestamping certificates.
func Intermediate(t testing.TB, parent Pair, key crypto.Signer, edits ...func(*x509.Certificate)) Pair {
	t.Helper()
	return New(t, parent, key, &x509.Certificate{
		Subject: pkix.Name{CommonName: "intermediate"}, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}, edits...)
}

// TSA returns a timestamping certificate.
func TSA(t testing.TB, parent Pair, key crypto.Signer, edits ...func(*x509.Certificate)) *x509.Certificate {
	t.Helper()
	return New(t, parent, key, &x509.Certificate{
		Subject: pkix.Name{CommonName: "tsa"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtraExtensions: []pkix.Extension{EKU(t, true, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 8})},
	}, edits...).Cert
}

// EKU returns an extended key usage extension. RFC 3161 requires this extension
// to be critical in timestamping certificates, which crypto/x509 doesn't do.
func EKU(t testing.TB, critical bool, usages ...asn1.ObjectIdentifier) pkix.Extension {
	t.Helper()
	value, err := asn1.Marshal(usages)
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: critical, Value: value}
}

// New returns a certificate for key issued by parent. It is valid from an hour
// ago until tomorrow unless an edit changes that.
func New(t testing.TB, parent Pair, key crypto.Signer, template *x509.Certificate, edits ...func(*x509.Certificate)) Pair {
	t.Helper()
	template.BasicConstraintsValid = true
	template.NotBefore, template.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)
	for _, edit := range edits {
		edit(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent.Cert, key.Public(), parent.Key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return Pair{cert, key}
}

// Write stores certificates and a key as PEM files in a temporary directory.
func Write(t testing.TB, key crypto.Signer, certs ...*x509.Certificate) (certPath, keyPath string) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	var blocks []*pem.Block
	for _, cert := range certs {
		blocks = append(blocks, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	}
	return WritePEM(t, blocks...), WritePEM(t, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// WritePEM stores blocks in a file in a temporary directory.
func WritePEM(t testing.TB, blocks ...*pem.Block) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file.pem")
	var data []byte
	for _, block := range blocks {
		data = append(data, pem.EncodeToMemory(block)...)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
