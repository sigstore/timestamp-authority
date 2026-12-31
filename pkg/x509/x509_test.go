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

package x509

import (
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/timestamp-authority/v3/internal/testcert"
)

func TestOIDs(t *testing.T) {
	for want, oid := range map[string]asn1.ObjectIdentifier{
		"2.5.29.37":             EKUOID,
		"1.3.6.1.5.5.7.3.8":     EKUTimestampingOID,
		"1.3.6.1.4.1.57264.2":   PolicyOID,
		"1.3.6.1.4.1.57264.2.1": PolicyOIDPQC,
	} {
		if oid.String() != want {
			t.Errorf("got %v, want %s", oid, want)
		}
	}
}

func TestVerifyCertChain(t *testing.T) {
	var (
		key, otherKey, pqKey = testcert.ECDSA(t), testcert.ECDSA(t), testcert.MLDSA(t)
		root                 = testcert.CA(t, "root", testcert.ECDSA(t))
		intermediate         = testcert.Intermediate(t, root, testcert.ECDSA(t))
		pqRoot               = testcert.CA(t, "ML-DSA root", testcert.MLDSA(t))
		pqIntermediate       = testcert.Intermediate(t, pqRoot, testcert.MLDSA(t))
		anyEKU               = asn1.ObjectIdentifier{2, 5, 29, 37, 0}
	)
	chain := func(certs ...*x509.Certificate) []*x509.Certificate { return certs }
	under := func(root, ca testcert.Pair, key crypto.Signer, edits ...func(*x509.Certificate)) []*x509.Certificate {
		return chain(testcert.TSA(t, ca, key, edits...), ca.Cert, root.Cert)
	}
	// leaf is a valid chain apart from the edit to its leaf.
	leaf := func(edit func(*x509.Certificate)) []*x509.Certificate { return under(root, intermediate, key, edit) }
	// through is a valid chain apart from the edit to its intermediate.
	through := func(edit func(*x509.Certificate)) []*x509.Certificate {
		return under(root, testcert.Intermediate(t, root, testcert.ECDSA(t), edit), key)
	}
	keyUsage := func(usage x509.KeyUsage) []*x509.Certificate {
		return leaf(func(c *x509.Certificate) { c.KeyUsage = usage })
	}
	eku := func(critical bool, usages ...asn1.ObjectIdentifier) []*x509.Certificate {
		return leaf(func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{testcert.EKU(t, critical, usages...)}
		})
	}
	noEKU := func(c *x509.Certificate) { c.ExtKeyUsage = nil }

	for _, tc := range []struct {
		name    string
		chain   []*x509.Certificate
		signer  crypto.Signer
		lax     bool   // don't check the intermediates' EKU
		wantErr string // empty for a valid chain
	}{
		{name: "leaf, intermediate and root", chain: under(root, intermediate, key), signer: key},
		{name: "leaf and root", chain: chain(testcert.TSA(t, root, key), root.Cert), signer: key},
		{name: "ML-DSA", chain: under(pqRoot, pqIntermediate, pqKey), signer: pqKey},
		{name: "no key usage", chain: keyUsage(0), signer: key},
		{name: "contentCommitment", chain: keyUsage(x509.KeyUsageContentCommitment), signer: key},
		{name: "unrestricted intermediate", chain: through(noEKU), signer: key, lax: true},

		{name: "ML-DSA leaf only", chain: under(root, intermediate, pqKey), signer: pqKey, wantErr: "must not mix ML-DSA"},
		{name: "ECDSA leaf only", chain: under(pqRoot, pqIntermediate, key), signer: key, wantErr: "must not mix ML-DSA"},
		{name: "ML-DSA intermediate only", chain: under(root, testcert.Intermediate(t, root, testcert.MLDSA(t)), key), signer: key, wantErr: "must not mix ML-DSA"},
		{name: "ECDSA intermediate only", chain: under(pqRoot, testcert.Intermediate(t, pqRoot, testcert.ECDSA(t)), pqKey), signer: pqKey, wantErr: "must not mix ML-DSA"},
		{name: "empty", signer: key, wantErr: "must contain a leaf certificate"},
		{name: "nil leaf", chain: chain(nil, root.Cert), signer: key, wantErr: "must contain a leaf certificate"},
		{name: "leaf only", chain: chain(testcert.TSA(t, root, key)), signer: key, wantErr: "must contain at least two"},
		{name: "no signer", chain: under(root, intermediate, key), wantErr: "signer must not be nil"},
		{name: "another key", chain: under(root, intermediate, key), signer: otherKey, wantErr: "public keys are not equal"},
		{name: "another root", chain: under(testcert.CA(t, "other", testcert.ECDSA(t)), intermediate, key), signer: key, wantErr: "unknown authority"},
		{name: "root first", chain: chain(root.Cert, intermediate.Cert, testcert.TSA(t, intermediate, key)), signer: key, wantErr: "x509: "},
		{name: "expired leaf", chain: leaf(func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) }), signer: key, wantErr: "expired"},
		{name: "expired intermediate", chain: through(func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) }), signer: key, wantErr: "expired"},
		{name: "unrestricted intermediate, strict", chain: through(noEKU), signer: key, wantErr: "must have extended key usage timestamping"},
		{name: "leaf as root", chain: func() []*x509.Certificate { c := testcert.TSA(t, root, key); return chain(c, c) }(), signer: key, wantErr: "not a CA"},
		{name: "CA as leaf", chain: leaf(func(c *x509.Certificate) { c.IsCA = true }), signer: key, wantErr: "end-entity"},
		{name: "keyAgreement", chain: keyUsage(x509.KeyUsageKeyAgreement), signer: key, wantErr: "key usage"},
		{name: "no EKU", chain: leaf(func(c *x509.Certificate) { c.ExtraExtensions = nil }), signer: key, wantErr: "should only contain one EKU"},
		{name: "extra EKU", chain: eku(true, EKUTimestampingOID, asn1.ObjectIdentifier{1, 2, 3, 4, 5}), signer: key, wantErr: "should only contain one EKU"},
		{name: "any EKU", chain: eku(true, anyEKU), signer: key, wantErr: "must be set to timestamping"},
		{name: "EKU not critical", chain: eku(false, EKUTimestampingOID), signer: key, wantErr: "must set EKU to critical"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := VerifyCertChain(tc.chain, tc.signer, !tc.lax)
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("got error %v, want %q", err, tc.wantErr)
			}
		})
	}
}
