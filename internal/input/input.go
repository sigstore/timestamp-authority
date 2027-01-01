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

// Package input parses values that can be in both a flag and a JSON request.
package input

import (
	"crypto"
	"encoding/asn1"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/sigstore/timestamp-authority/v3/pkg/verification"
)

// ErrBadOID is the error for text that isn't an object identifier.
var ErrBadOID = errors.New("invalid policy OID")

// ParseHash returns the hash algorithm with the given name, such as "sha256".
func ParseHash(name string) (crypto.Hash, error) {
	switch strings.ToLower(name) {
	case "sha256":
		return crypto.SHA256, nil
	case "sha384":
		return crypto.SHA384, nil
	case "sha512":
		return crypto.SHA512, nil
	case "sha1":
		return 0, verification.ErrWeakHashAlg
	default:
		return 0, fmt.Errorf("%w: %q", verification.ErrUnsupportedHashAlg, name)
	}
}

// ParseOID parses an object identifier in dotted notation.
func ParseOID(s string) (asn1.ObjectIdentifier, error) {
	parts := strings.Split(s, ".")
	if len(parts) > 129 {
		return nil, fmt.Errorf("%w: too many components", ErrBadOID)
	}
	oid := make(asn1.ObjectIdentifier, len(parts))
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrBadOID, err)
		}
		oid[i] = n
	}
	return oid, nil
}
