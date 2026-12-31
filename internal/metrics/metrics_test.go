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

package metrics

import (
	"math"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func scrape(m *Metrics) string {
	w := httptest.NewRecorder()
	m.ServeHTTP(w, nil)
	return w.Body.String()
}

func TestMetrics(t *testing.T) {
	m := New(time.Now().Add(48 * time.Hour))
	if out := scrape(m); strings.Contains(out, "http_requests_total") || !strings.Contains(out, "certificate_valid_days_remaining 1.99") {
		t.Errorf("before any request: got\n%s", out)
	}
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() { m.Observe("/ping", "GET", 200, 2*time.Millisecond) })
		wg.Go(func() { scrape(m) }) // the race detector notices if the lock is missing
	}
	wg.Wait()
	m.Observe("/ping", "GET", 200, time.Minute)
	out := scrape(m)
	for _, want := range []string{
		"# HELP timestamp_authority_http_requests_total Total number of HTTP requests by status code, path, and method.\n" +
			"# TYPE timestamp_authority_http_requests_total counter\n" +
			`timestamp_authority_http_requests_total{code="200",method="GET",path="/ping"} 11` + "\n",
		`timestamp_authority_latency_by_api_bucket{method="GET",path="/ping",le="1e+06"} 0`,
		`timestamp_authority_latency_by_api_bucket{method="GET",path="/ping",le="2.5132106297923615e+06"} 10`,
		`timestamp_authority_latency_by_api_bucket{method="GET",path="/ping",le="+Inf"} 11`,
		`timestamp_authority_latency_by_api_sum{method="GET",path="/ping"} 6.002e+10`,
		`timestamp_authority_latency_by_api_count{method="GET",path="/ping"} 11`,
		"# TYPE timestamp_authority_api_latency_summary summary\n" +
			`timestamp_authority_api_latency_summary_sum{code="200",path="/ping"} 6.002e+10`,
		`timestamp_authority_build_info{build_date="`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}

// TestFormat checks the output against the rules of the text format: each family
// is announced once, before its samples, and histogram buckets are cumulative.
func TestFormat(t *testing.T) {
	m := New(time.Now().Add(time.Hour))
	for _, elapsed := range []time.Duration{0, time.Millisecond, 3 * time.Millisecond, time.Second, 4 * time.Second, time.Hour} {
		m.Observe("/ping", "GET", 200, elapsed)
		m.Observe("/api/v1/timestamp", "POST", 400, elapsed)
	}
	w := httptest.NewRecorder()
	m.ServeHTTP(w, nil)
	if got := w.Header().Get("Content-Type"); got != "text/plain; version=0.0.4; charset=utf-8" {
		t.Errorf("got type %q", got)
	}

	sample := regexp.MustCompile(`^([a-z_]+?)(_bucket|_sum|_count)?(?:\{((?:[a-z_]+="[^"\\]*",?)+)\})? (\S+)$`)
	le := regexp.MustCompile(`,?le="([^"]+)"`)
	kinds, samples := map[string]string{}, map[string]bool{}
	type bucket struct{ bound, count float64 }
	last := map[string]bucket{}
	family := ""
	for line := range strings.Lines(w.Body.String()) {
		line = strings.TrimSuffix(line, "\n")
		if rest, ok := strings.CutPrefix(line, "# HELP "); ok {
			family, _, _ = strings.Cut(rest, " ")
			continue
		}
		if rest, ok := strings.CutPrefix(line, "# TYPE "); ok {
			name, kind, _ := strings.Cut(rest, " ")
			if name != family || kinds[name] != "" {
				t.Errorf("misplaced %q", line)
			}
			kinds[name] = kind
			continue
		}
		parts := sample.FindStringSubmatch(line)
		if parts == nil {
			t.Errorf("malformed line %q", line)
			continue
		}
		name, suffix, labels := parts[1], parts[2], parts[3]
		value, err := strconv.ParseFloat(parts[4], 64)
		if err != nil || name != family || (suffix != "") != (kinds[name] == "histogram" || kinds[name] == "summary") {
			t.Errorf("bad sample %q in the %s %s: %v", line, kinds[family], family, err)
		}
		if id := name + suffix + labels; samples[id] {
			t.Errorf("repeated sample %q", line)
		} else {
			samples[id] = true
		}
		switch series := name + le.ReplaceAllString(labels, ""); suffix {
		case "_bucket":
			bound, err := strconv.ParseFloat(le.FindStringSubmatch(labels)[1], 64)
			if previous, ok := last[series]; err != nil || ok && (bound <= previous.bound || value < previous.count) {
				t.Errorf("bucket out of order: %q after %v", line, previous)
			}
			last[series] = bucket{bound, value}
		case "_count":
			if kinds[name] == "histogram" && last[series] != (bucket{math.Inf(1), value}) {
				t.Errorf("got %q after bucket %v", line, last[series])
			}
		}
	}
	if len(kinds) != 6 || len(last) != 4 {
		t.Errorf("got families %v and histograms %v", kinds, last)
	}
}

// The bounds are those of v2, since changing them would break dashboards. The
// computed ones can differ in the last digits between CPU architectures.
func TestBuckets(t *testing.T) {
	m := New(time.Now())
	m.Observe("/ping", "GET", 200, 0)
	out := scrape(m)
	for prefix, want := range map[string][]float64{
		`timestamp_authority_api_latency_bucket{code="200",path="/ping",le="`:      {.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, math.Inf(1)},
		`timestamp_authority_latency_by_api_bucket{method="GET",path="/ping",le="`: {1e6, 2.51321063e6, 6.31622767e6, 1.58740105e7, 3.98947320e7, 1.00263864e8, 2.51984210e8, 6.33289395e8, 1.59158964e9, 4e9, math.Inf(1)},
	} {
		var got []float64
		for line := range strings.Lines(out) {
			if rest, ok := strings.CutPrefix(line, prefix); ok {
				bound, _, _ := strings.Cut(rest, `"`)
				value, err := strconv.ParseFloat(bound, 64)
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, value)
			}
		}
		if !slices.EqualFunc(got, want, func(a, b float64) bool { return a == b || math.Abs(a/b-1) < 1e-8 }) {
			t.Errorf("%s: got %v, want %v", prefix, got, want)
		}
	}
}

// A bucket includes its upper bound.
func TestBucketBounds(t *testing.T) {
	m := New(time.Now())
	m.Observe("/ping", "GET", 200, time.Millisecond)
	m.Observe("/ping", "GET", 200, time.Millisecond+1)
	if out := scrape(m); !strings.Contains(out, `by_api_bucket{method="GET",path="/ping",le="1e+06"} 1`+"\n") {
		t.Errorf("got\n%s", out)
	}
}
