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

// Package buildinfo says which version of the code a binary was built from.
package buildinfo

import "runtime/debug"

// GoReleaser sets these variables, because it builds from the Go module proxy,
// which doesn't have the git history. For other builds, Go stores the commit in
// the binary.
var (
	commit = "unknown"
	date   = "unknown"
)

// Get returns the version, the git commit and the date of that commit.
func Get() (version, revision, time string) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown", commit, date
	}
	return from(info)
}

func from(info *debug.BuildInfo) (version, revision, time string) {
	revision, time = commit, date
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.time":
			time = s.Value
		}
	}
	return info.Main.Version, revision, time
}
