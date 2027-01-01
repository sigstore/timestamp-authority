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

package input

import (
	"crypto"
	"errors"
	"strings"
	"testing"

	"github.com/sigstore/timestamp-authority/v3/pkg/verification"
)

func TestParseHash(t *testing.T) {
	for name, want := range map[string]crypto.Hash{"sha256": crypto.SHA256, "SHA384": crypto.SHA384, "sha512": crypto.SHA512} {
		if hash, err := ParseHash(name); err != nil || hash != want {
			t.Errorf("%s: got %v, %v", name, hash, err)
		}
	}
	for name, want := range map[string]error{
		"sha1": verification.ErrWeakHashAlg, "md5": verification.ErrUnsupportedHashAlg, "": verification.ErrUnsupportedHashAlg,
	} {
		if hash, err := ParseHash(name); !errors.Is(err, want) {
			t.Errorf("%q: got %v, %v, want error %v", name, hash, err, want)
		}
	}
}

func TestParseOID(t *testing.T) {
	longest := "1.2" + strings.Repeat(".1", 127)
	for _, oid := range []string{"1.3.6.1.4.1.57264.2", longest} {
		if parsed, err := ParseOID(oid); err != nil || parsed.String() != oid {
			t.Errorf("%s: got %v, %v", oid, parsed, err)
		}
	}
	for _, oid := range []string{"", "1.2.", "1.a", longest + ".1"} {
		if parsed, err := ParseOID(oid); !errors.Is(err, ErrBadOID) {
			t.Errorf("%q: got %v, %v", oid, parsed, err)
		}
	}
}
