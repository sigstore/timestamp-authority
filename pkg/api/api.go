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

package api

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pkg/errors"
	"github.com/spf13/viper"

	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/timestamp-authority/v2/pkg/log"
	"github.com/sigstore/timestamp-authority/v2/pkg/signer"
	tsx509 "github.com/sigstore/timestamp-authority/v2/pkg/x509"
)

type API struct {
	tsaSigner             crypto.Signer           // the signer to use for timestamping
	tsaSignerHash         crypto.Hash             // hash algorithm used to hash pre-signed timestamps
	certChain             []*x509.Certificate     // timestamping cert chain
	certChainPem          string                  // PEM encoded timestamping cert chain
	includeChain          bool                    // Whether to include the full issuing chain or just the leaf certificate
	useHTTP201            bool                    // Whether to use HTTP 201 Created instead of HTTP 200 OK for timestamp responses
	defaultPolicyOID      asn1.ObjectIdentifier   // Default policy OID to use if none is specified in the request
	acceptedPolicyOIDs    []asn1.ObjectIdentifier // List of policy OIDs accepted in timestamp requests
	allowCustomExtensions bool                    // Whether to allow and copy custom request extensions into the signed timestamp
}

func parseOID(oidStr string) (asn1.ObjectIdentifier, error) {
	var oid asn1.ObjectIdentifier
	if c := strings.Count(oidStr, "."); c > 128 {
		return nil, fmt.Errorf("oid has too many sub identifiers")
	}
	for _, v := range strings.SplitN(oidStr, ".", 129) {
		i, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("failed to parse OID component %q: %w", v, err)
		}
		oid = append(oid, i)
	}
	return oid, nil
}

func parseAllowedCriticalExtensions(oidStrs []string) ([]asn1.ObjectIdentifier, error) {
	var allowed []asn1.ObjectIdentifier
	for _, oidStr := range oidStrs {
		oid, err := parseOID(oidStr)
		if err != nil {
			return nil, fmt.Errorf("failed to parse allowed critical extension OID %q: %w", oidStr, err)
		}
		allowed = append(allowed, oid)
	}
	return allowed, nil
}

func validatePolicyOID(oid asn1.ObjectIdentifier, isMLDSASigner bool) error {
	switch {
	case oid.Equal(tsx509.PolicyOID):
		if isMLDSASigner {
			return fmt.Errorf("policy OID %s does not support ML-DSA signers, use %s instead", oid, tsx509.PolicyOIDPQC)
		}
	case oid.Equal(tsx509.PolicyOIDPQC):
		if !isMLDSASigner {
			return fmt.Errorf("policy OID %s requires an ML-DSA signer", oid)
		}
	}
	return nil
}

func NewAPI() (*API, error) {
	ctx := context.Background()

	defaultTSASignerHash := "sha256"
	if viper.GetBool("experimental-enable-pqc") {
		defaultTSASignerHash = "sha512"
	}
	if viper.IsSet("timestamp-signer-hash") {
		defaultTSASignerHash = viper.GetString("timestamp-signer-hash")
	}
	tsaSignerHash, err := signer.HashToAlg(defaultTSASignerHash)
	if err != nil {
		return nil, errors.Wrap(err, "error getting hash")
	}
	tsaSigner, err := signer.NewCryptoSigner(ctx, tsaSignerHash,
		viper.GetString("timestamp-signer"),
		viper.GetString("kms-key-resource"),
		viper.GetString("tink-key-resource"), viper.GetString("tink-keyset-path"),
		viper.GetString("tink-hcvault-token"),
		viper.GetString("file-signer-key-path"), viper.GetString("file-signer-passwd"))
	if err != nil {
		return nil, errors.Wrap(err, "getting new tsa signer")
	}
	_, isMLDSASigner := tsaSigner.Public().(*mldsa.PublicKey)
	if isMLDSASigner && !viper.GetBool("experimental-enable-pqc") {
		return nil, errors.New("ML-DSA signers require --experimental-enable-pqc")
	}
	if !isMLDSASigner && viper.GetBool("experimental-enable-pqc") {
		return nil, errors.New("--experimental-enable-pqc requires an ML-DSA signer")
	}

	var certChain []*x509.Certificate

	// KMS, Tink and File signers require a provided certificate chain
	if viper.GetString("timestamp-signer") != signer.MemoryScheme {
		certChainPath := viper.GetString("certificate-chain-path")
		data, err := os.ReadFile(filepath.Clean(certChainPath))
		if err != nil {
			return nil, err
		}
		certChain, err = cryptoutils.LoadCertificatesFromPEM(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		allowedCriticalExtensions, err := parseAllowedCriticalExtensions(viper.GetStringSlice("allow-critical-extension"))
		if err != nil {
			return nil, err
		}
		if err := tsx509.VerifyCertChainWithAllowedCriticalExtensions(certChain, tsaSigner, viper.GetBool("enforce-intermediate-eku"), allowedCriticalExtensions); err != nil {
			return nil, err
		}
		for _, oid := range allowedCriticalExtensions {
			log.Logger.Warnf("Allowing critical certificate extension %s in the TSA certificate chain; timestamps signed with this chain may be rejected by Sigstore clients and other verifiers that do not recognize the extension", oid)
		}
	} else {
		// Generate an in-memory TSA certificate chain
		certChain, err = signer.NewTimestampingCertWithChain(tsaSigner)
		if err != nil {
			return nil, errors.Wrap(err, "generating timestamping cert chain")
		}
	}

	certChainPEM, err := cryptoutils.MarshalCertificatesToPEM(certChain)
	if err != nil {
		return nil, fmt.Errorf("marshal certificates to PEM: %w", err)
	}

	defaultPolicyOID := tsx509.PolicyOID
	if viper.GetBool("experimental-enable-pqc") {
		defaultPolicyOID = tsx509.PolicyOIDPQC
	}
	if viper.IsSet("default-policy-oid") {
		defaultPolicyOIDStr := viper.GetString("default-policy-oid")
		defaultPolicyOID, err = parseOID(defaultPolicyOIDStr)
		if err != nil {
			return nil, fmt.Errorf("failed to parse default policy OID %q: %w", defaultPolicyOIDStr, err)
		}
	}
	if err := validatePolicyOID(defaultPolicyOID, isMLDSASigner); err != nil {
		return nil, fmt.Errorf("default policy OID %q: %w", defaultPolicyOID, err)
	}

	acceptedPolicyOIDs := []asn1.ObjectIdentifier{defaultPolicyOID}
	if viper.IsSet("accepted-policy-oids") {
		acceptedPolicyOIDs = nil
		for _, oidStr := range viper.GetStringSlice("accepted-policy-oids") {
			oid, err := parseOID(oidStr)
			if err != nil {
				return nil, fmt.Errorf("failed to parse accepted policy OID %q: %w", oidStr, err)
			}
			if err := validatePolicyOID(oid, isMLDSASigner); err != nil {
				return nil, fmt.Errorf("accepted policy OID %q: %w", oidStr, err)
			}
			acceptedPolicyOIDs = append(acceptedPolicyOIDs, oid)
		}
	}

	return &API{
		tsaSigner:             tsaSigner,
		tsaSignerHash:         tsaSignerHash,
		certChain:             certChain,
		certChainPem:          string(certChainPEM),
		includeChain:          viper.GetBool("include-chain-in-response"),
		useHTTP201:            viper.GetBool("use-http-201"),
		defaultPolicyOID:      defaultPolicyOID,
		acceptedPolicyOIDs:    acceptedPolicyOIDs,
		allowCustomExtensions: viper.GetBool("allow-custom-extensions"),
	}, nil
}

var (
	api *API
)

func ConfigureAPI() {
	var err error

	api, err = NewAPI()
	if err != nil {
		log.Logger.Panic(err)
	}
}
