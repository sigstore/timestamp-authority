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

package buildinfo

import (
	"runtime/debug"
	"testing"
)

func TestFrom(t *testing.T) {
	defer func(c, d string) { commit, date = c, d }(commit, date)
	git := []debug.BuildSetting{
		{Key: "vcs", Value: "git"}, {Key: "vcs.revision", Value: "git commit"},
		{Key: "vcs.time", Value: "git date"}, {Key: "vcs.modified", Value: "false"},
	}
	for _, tc := range []struct {
		name                 string
		commit, date         string // set by GoReleaser
		settings             []debug.BuildSetting
		wantCommit, wantDate string
	}{
		{"from git", "unknown", "unknown", git, "git commit", "git date"},
		{"from the module proxy", "flag commit", "flag date", nil, "flag commit", "flag date"},
		{"both", "flag commit", "flag date", git, "git commit", "git date"},
		{"neither", "unknown", "unknown", nil, "unknown", "unknown"},
	} {
		commit, date = tc.commit, tc.date
		version, revision, day := from(&debug.BuildInfo{
			GoVersion: "go1.0", Path: "example.com/cmd", Settings: tc.settings,
			Main: debug.Module{Path: "example.com", Version: "v1.2.3", Sum: "h1:x"},
		})
		if version != "v1.2.3" || revision != tc.wantCommit || day != tc.wantDate {
			t.Errorf("%s: got %q, %q, %q", tc.name, version, revision, day)
		}
	}
}
