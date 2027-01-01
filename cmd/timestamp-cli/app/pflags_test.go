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

package app

import (
	"path/filepath"
	"testing"
)

func TestValidateTimestampServerURL(t *testing.T) {
	type test struct {
		caseDesc        string
		timestampServer string
		expectSuccess   bool
	}

	tests := []test{
		{
			caseDesc:      "value not specified",
			expectSuccess: false,
		},
		{
			caseDesc:        "valid timestamp_server value",
			timestampServer: "http://localhost:3000",
			expectSuccess:   true,
		},
		{
			caseDesc:        "valid URL, invalid scheme",
			timestampServer: "ldap://localhost:3000",
			expectSuccess:   false,
		},
		{
			caseDesc:        "invalid URL",
			timestampServer: "hteeteepeeColonSlashSlashlocalhost:3000",
			expectSuccess:   false,
		},
		{
			caseDesc:        "local path",
			timestampServer: "/localhost",
			expectSuccess:   false,
		},
	}

	for _, tc := range tests {
		if err := rootCmd.PersistentFlags().Set("timestamp_server", tc.timestampServer); (err == nil) != tc.expectSuccess {
			t.Errorf("unexpected result in '%v': %v", tc.caseDesc, err)
		}
	}
}

func TestFlagValueType(t *testing.T) {
	tests := []struct {
		flagType FlagType
		want     string
	}{
		{fileFlag, "file"},
		{urlFlag, "url"},
		{oidFlag, "oid"},
		{formatFlag, "format"},
		{timeoutFlag, "timeout"},
	}

	for _, tc := range tests {
		if got := NewFlagValue(tc.flagType, "").Type(); got != tc.want {
			t.Errorf("Type() for %q = %q, want %q", tc.flagType, got, tc.want)
		}
	}
}

func TestFlagValueSet(t *testing.T) {
	tests := []struct {
		flagType FlagType
		value    string
		valid    bool
	}{
		{fileFlag, "pflags_test.go", true},
		{fileFlag, "", false},
		{fileFlag, t.TempDir(), false},
		{fileFlag, filepath.Join(t.TempDir(), "missing"), false},
		{urlFlag, "https://timestamp.sigstore.dev", true},
		{urlFlag, "http://localhost:3000/api/v1", true},
		{urlFlag, "https://", false},
		{urlFlag, "https://:8080", false},
		{urlFlag, "httpfoo://timestamp.sigstore.dev", false},
		{urlFlag, "http:timestamp.sigstore.dev", false},
		{urlFlag, "HTTPS://timestamp.sigstore.dev", false},
		{urlFlag, "http://local host", false},
		{oidFlag, "1.3.6.1.4.1.57264.2", true},
		{oidFlag, "", false},
		{oidFlag, "1", false},
		{oidFlag, "3.1", false},
		{oidFlag, "1.40", false},
		{oidFlag, "-1.2.3", false},
		{oidFlag, "+1.2.3", false},
		{oidFlag, "1.2.-3", false},
		{oidFlag, "1..2", false},
		{oidFlag, "1.2.", false},
		{oidFlag, "1.a", false},
		{formatFlag, "json", true},
		{formatFlag, "default", true},
		{formatFlag, "", false},
		{formatFlag, "yaml", false},
		{timeoutFlag, "30s", true},
		{timeoutFlag, "0s", true},
		{timeoutFlag, "-1s", false},
		{timeoutFlag, "30", false},
	}

	for _, tc := range tests {
		if err := NewFlagValue(tc.flagType, "").Set(tc.value); (err == nil) != tc.valid {
			t.Errorf("%s flag, Set(%q) = %v, want valid = %t", tc.flagType, tc.value, err, tc.valid)
		}
	}
}
