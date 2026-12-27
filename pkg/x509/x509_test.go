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
	"crypto/x509"
	"encoding/asn1"
	"strings"
	"testing"

	"github.com/sigstore/timestamp-authority/v2/pkg/x509/testutils"
)

func TestVerifyCertChain(t *testing.T) {
	// success with leaf, intermediate, and root
	rootCert, rootKey, _ := testutils.GenerateRootCa()
	subCert, subKey, _ := testutils.GenerateSubordinateCa(rootCert, rootKey)
	leafCert, leafKey, _ := testutils.GenerateLeafCert(subCert, subKey)
	if err := VerifyCertChain([]*x509.Certificate{leafCert, subCert, rootCert}, leafKey, true); err != nil {
		t.Fatalf("unexpected failure verifying certificate chain: %v", err)
	}

	// success with leaf and root
	leafFromRootCert, leafFromRootKey, _ := testutils.GenerateLeafCert(rootCert, rootKey)
	if err := VerifyCertChain([]*x509.Certificate{leafFromRootCert, rootCert}, leafFromRootKey, true); err != nil {
		t.Fatalf("unexpected failure verifying certificate chain: %v", err)
	}

	// success with an all-ML-DSA chain (leaf, intermediate, and root)
	mldsaRootCert, mldsaRootKey, err := testutils.GenerateMLDSARootCa()
	if err != nil {
		t.Fatalf("unexpected failure generating ML-DSA root certificate: %v", err)
	}
	mldsaSubCert, mldsaSubKey, err := testutils.GenerateMLDSASubordinateCa(mldsaRootCert, mldsaRootKey)
	if err != nil {
		t.Fatalf("unexpected failure generating ML-DSA intermediate certificate: %v", err)
	}
	mldsaChainLeafCert, mldsaChainLeafKey, err := testutils.GenerateMLDSALeafCert(mldsaSubCert, mldsaSubKey)
	if err != nil {
		t.Fatalf("unexpected failure generating ML-DSA leaf certificate: %v", err)
	}
	if err := VerifyCertChain([]*x509.Certificate{mldsaChainLeafCert, mldsaSubCert, mldsaRootCert}, mldsaChainLeafKey, true); err != nil {
		t.Fatalf("unexpected failure verifying all-ML-DSA certificate chain: %v", err)
	}

	// failure: ML-DSA leaf under a non-ML-DSA (ECDSA) intermediate and root
	mixedLeafCert, mixedLeafKey, err := testutils.GenerateMLDSALeafCert(subCert, subKey)
	if err != nil {
		t.Fatalf("unexpected failure generating mixed-chain ML-DSA leaf certificate: %v", err)
	}
	if err := VerifyCertChain([]*x509.Certificate{mixedLeafCert, subCert, rootCert}, mixedLeafKey, true); err == nil || !strings.Contains(err.Error(), "must not mix ML-DSA") {
		t.Fatalf("expected failure verifying a chain mixing ML-DSA and non-ML-DSA public keys: %v", err)
	}

	// failure: non-ML-DSA (ECDSA) leaf under an ML-DSA intermediate and root
	mixedMLDSALeafCert, mixedMLDSALeafKey, err := testutils.GenerateLeafCert(mldsaSubCert, mldsaSubKey)
	if err != nil {
		t.Fatalf("unexpected failure generating mixed-chain ECDSA leaf certificate: %v", err)
	}
	if err := VerifyCertChain([]*x509.Certificate{mixedMLDSALeafCert, mldsaSubCert, mldsaRootCert}, mixedMLDSALeafKey, true); err == nil || !strings.Contains(err.Error(), "must not mix ML-DSA") {
		t.Fatalf("expected failure verifying a chain mixing non-ML-DSA and ML-DSA public keys: %v", err)
	}

	// failure: ECDSA leaf and root, but an ML-DSA intermediate in between
	oddMLDSASubCert, oddMLDSASubKey, err := testutils.GenerateMLDSASubordinateCa(rootCert, rootKey)
	if err != nil {
		t.Fatalf("unexpected failure generating odd-intermediate ML-DSA certificate: %v", err)
	}
	oddLeafCert, oddLeafKey, err := testutils.GenerateLeafCert(oddMLDSASubCert, oddMLDSASubKey)
	if err != nil {
		t.Fatalf("unexpected failure generating odd-intermediate chain leaf certificate: %v", err)
	}
	if err := VerifyCertChain([]*x509.Certificate{oddLeafCert, oddMLDSASubCert, rootCert}, oddLeafKey, true); err == nil || !strings.Contains(err.Error(), "must not mix ML-DSA") {
		t.Fatalf("expected failure verifying a chain with an ML-DSA intermediate between ECDSA leaf and root: %v", err)
	}

	// failure: ML-DSA leaf and root, but an ECDSA intermediate in between
	oddECDSASubCert, oddECDSASubKey, err := testutils.GenerateSubordinateCa(mldsaRootCert, mldsaRootKey)
	if err != nil {
		t.Fatalf("unexpected failure generating odd-intermediate ECDSA certificate: %v", err)
	}
	oddMLDSALeafCert, oddMLDSALeafKey, err := testutils.GenerateMLDSALeafCert(oddECDSASubCert, oddECDSASubKey)
	if err != nil {
		t.Fatalf("unexpected failure generating odd-intermediate chain ML-DSA leaf certificate: %v", err)
	}
	if err := VerifyCertChain([]*x509.Certificate{oddMLDSALeafCert, oddECDSASubCert, mldsaRootCert}, oddMLDSALeafKey, true); err == nil || !strings.Contains(err.Error(), "must not mix ML-DSA") {
		t.Fatalf("expected failure verifying a chain with an ECDSA intermediate between ML-DSA leaf and root: %v", err)
	}

	// failure: not enough certificates
	if err := VerifyCertChain([]*x509.Certificate{leafCert}, leafKey, true); err == nil || !strings.Contains(err.Error(), "must contain at least two") {
		t.Fatalf("expected failure verifying certificate chain: %v", err)
	}

	// failure: no certificates passed
	if err := VerifyCertChain([]*x509.Certificate{}, leafKey, true); err == nil || !strings.Contains(err.Error(), "certificate chain must contain a leaf certificate") {
		t.Fatalf("expected failure verifying certificate chain: %v", err)
	}

	// failure: nil signer
	if err := VerifyCertChain([]*x509.Certificate{leafFromRootCert, rootCert}, nil, true); err == nil || !strings.Contains(err.Error(), "signer must not be nil") {
		t.Fatalf("expected failure verifying certificate chain: %v", err)
	}

	// failure: mismatched public key
	if err := VerifyCertChain([]*x509.Certificate{leafCert, subCert, rootCert}, leafFromRootKey, true); err == nil || !strings.Contains(err.Error(), "public keys are not equal") {
		t.Fatalf("expected failure verifying certificate chain: %v", err)
	}

	// failure: leaf carries an extra unrecognised EKU beyond timestamping, per RFC 3161 2.3
	extraEKULeaf, extraEKUKey, _ := testutils.GenerateLeafCert(subCert, subKey)
	extraEKULeaf.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3, 4, 5}}
	if err := VerifyCertChain([]*x509.Certificate{extraEKULeaf, subCert, rootCert}, extraEKUKey, true); err == nil || !strings.Contains(err.Error(), "should only contain one EKU") {
		t.Fatalf("expected failure verifying certificate chain with extra EKU: %v", err)
	}

	// failure: leaf's only EKU is anyExtendedKeyUsage rather than timestamping, per RFC 3161 2.3
	anyEKULeaf, anyEKUKey, _ := testutils.GenerateLeafCert(subCert, subKey)
	anyEKULeaf.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	if err := VerifyCertChain([]*x509.Certificate{anyEKULeaf, subCert, rootCert}, anyEKUKey, true); err == nil || !strings.Contains(err.Error(), "must be set to timestamping") {
		t.Fatalf("expected failure verifying certificate chain with anyExtendedKeyUsage leaf: %v", err)
	}

	// failure: leaf asserts the CA bit, so it is not an end-entity, per RFC 3161 2.3
	caLeaf, caLeafKey, _ := testutils.GenerateLeafCert(subCert, subKey)
	caLeaf.IsCA = true
	if err := VerifyCertChain([]*x509.Certificate{caLeaf, subCert, rootCert}, caLeafKey, true); err == nil || !strings.Contains(err.Error(), "end-entity") {
		t.Fatalf("expected failure verifying certificate chain with a CA leaf: %v", err)
	}

	// failure: leaf key usage does not permit signing
	keyAgreementLeaf, keyAgreementKey, _ := testutils.GenerateLeafCert(subCert, subKey)
	keyAgreementLeaf.KeyUsage = x509.KeyUsageKeyAgreement
	if err := VerifyCertChain([]*x509.Certificate{keyAgreementLeaf, subCert, rootCert}, keyAgreementKey, true); err == nil || !strings.Contains(err.Error(), "key usage") {
		t.Fatalf("expected failure verifying certificate chain with a non-signing leaf: %v", err)
	}
}

func TestVerifyCertChainWithAllowedCriticalExtensions(t *testing.T) {
	rootCert, rootKey, _ := testutils.GenerateRootCa()
	subCert, subKey, _ := testutils.GenerateSubordinateCa(rootCert, rootKey)
	leafCert, leafKey, _ := testutils.GenerateLeafCert(subCert, subKey)

	criticalOID := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 21, 10}
	otherOID := asn1.ObjectIdentifier{1, 2, 3, 4, 5}

	leafWithCritical := *leafCert
	leafWithCritical.UnhandledCriticalExtensions = []asn1.ObjectIdentifier{criticalOID}
	chain := []*x509.Certificate{&leafWithCritical, subCert, rootCert}

	t.Run("default rejects unhandled critical extension", func(t *testing.T) {
		for name, verify := range map[string]func() error{
			"VerifyCertChain": func() error {
				return VerifyCertChain(chain, leafKey, true)
			},
			"nil allowlist": func() error {
				return VerifyCertChainWithAllowedCriticalExtensions(chain, leafKey, true, nil)
			},
			"empty allowlist": func() error {
				return VerifyCertChainWithAllowedCriticalExtensions(chain, leafKey, true, []asn1.ObjectIdentifier{})
			},
		} {
			err := verify()
			if err == nil || !strings.Contains(err.Error(), "unhandled critical extension") {
				t.Fatalf("%s: expected unhandled critical extension error, got %v", name, err)
			}
		}
	})

	t.Run("non-matching allowlist still rejects", func(t *testing.T) {
		err := VerifyCertChainWithAllowedCriticalExtensions(chain, leafKey, true, []asn1.ObjectIdentifier{otherOID})
		if err == nil || !strings.Contains(err.Error(), "unhandled critical extension") {
			t.Fatalf("expected unhandled critical extension error, got %v", err)
		}
	})

	t.Run("matching allowlist only ignores listed OID", func(t *testing.T) {
		leafWithTwo := *leafCert
		leafWithTwo.UnhandledCriticalExtensions = []asn1.ObjectIdentifier{criticalOID, otherOID}
		twoChain := []*x509.Certificate{&leafWithTwo, subCert, rootCert}

		err := VerifyCertChainWithAllowedCriticalExtensions(twoChain, leafKey, true, []asn1.ObjectIdentifier{criticalOID})
		if err == nil || !strings.Contains(err.Error(), "unhandled critical extension") {
			t.Fatalf("expected unhandled critical extension error for non-allowed OID, got %v", err)
		}
		if len(leafWithTwo.UnhandledCriticalExtensions) != 2 {
			t.Fatalf("caller certificate was mutated: %v", leafWithTwo.UnhandledCriticalExtensions)
		}
	})

	t.Run("matching allowlist succeeds without mutating caller certs", func(t *testing.T) {
		err := VerifyCertChainWithAllowedCriticalExtensions(chain, leafKey, true, []asn1.ObjectIdentifier{criticalOID})
		if err != nil {
			t.Fatalf("unexpected failure verifying chain with allowed critical extension: %v", err)
		}
		if len(leafWithCritical.UnhandledCriticalExtensions) != 1 || !leafWithCritical.UnhandledCriticalExtensions[0].Equal(criticalOID) {
			t.Fatalf("caller certificate was mutated: %v", leafWithCritical.UnhandledCriticalExtensions)
		}
	})

	t.Run("allowlisted extension on intermediate", func(t *testing.T) {
		subWithCritical := *subCert
		subWithCritical.UnhandledCriticalExtensions = []asn1.ObjectIdentifier{criticalOID}
		intermediateChain := []*x509.Certificate{leafCert, &subWithCritical, rootCert}

		err := VerifyCertChainWithAllowedCriticalExtensions(intermediateChain, leafKey, true, []asn1.ObjectIdentifier{criticalOID})
		if err != nil {
			t.Fatalf("unexpected failure verifying chain with allowed critical extension on intermediate: %v", err)
		}
		if len(subWithCritical.UnhandledCriticalExtensions) != 1 || !subWithCritical.UnhandledCriticalExtensions[0].Equal(criticalOID) {
			t.Fatalf("caller intermediate certificate was mutated: %v", subWithCritical.UnhandledCriticalExtensions)
		}
	})
}
