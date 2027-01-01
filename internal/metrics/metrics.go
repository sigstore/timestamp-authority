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

// Package metrics counts requests and serves the totals in the Prometheus text
// format: https://prometheus.io/docs/instrumenting/exposition_formats/
package metrics

import (
	"bytes"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/sigstore/timestamp-authority/v3/internal/buildinfo"
)

// Metrics holds the server's metrics and is the handler for the scrape endpoint.
type Metrics struct {
	notAfter time.Time // the earliest expiry date in the signing chain

	mu       sync.Mutex
	families []*family
}

// Indexes into Metrics.families.
const (
	latency = iota
	latencySummary
	latencyByAPI
	requestCount
)

// New returns metrics for a server whose signing chain expires at notAfter.
func New(notAfter time.Time) *Metrics {
	// Ten buckets from 1ms to 4s, in nanoseconds, evenly spaced on a log scale.
	exponential := make([]float64, 10)
	low, high := float64(time.Millisecond), float64(4*time.Second)
	for i := range exponential {
		exponential[i] = low * math.Pow(math.Pow(high/low, 1.0/9), float64(i))
	}
	return &Metrics{notAfter: notAfter, families: []*family{
		latency: {
			name: "timestamp_authority_api_latency", help: "API Latency on calls", kind: "histogram",
			buckets: []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10},
		},
		latencySummary: {name: "timestamp_authority_api_latency_summary", help: "API Latency on calls", kind: "summary"},
		latencyByAPI: {
			name: "timestamp_authority_latency_by_api", help: "API Latency (in ns) by path and method", kind: "histogram",
			buckets: exponential,
		},
		requestCount: {
			name: "timestamp_authority_http_requests_total",
			help: "Total number of HTTP requests by status code, path, and method.", kind: "counter",
		},
	}}
}

// Observe records a finished request. It keeps separate counts for every path
// and method, so don't pass values that clients can choose freely.
func (m *Metrics) Observe(path, method string, code int, elapsed time.Duration) {
	ns := float64(elapsed)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.families[latency].observe(fmt.Sprintf(`code="%d",path=%q`, code, path), ns)
	m.families[latencySummary].observe(fmt.Sprintf(`code="%d",path=%q`, code, path), ns)
	m.families[latencyByAPI].observe(fmt.Sprintf(`method=%q,path=%q`, method, path), ns)
	m.families[requestCount].observe(fmt.Sprintf(`code="%d",method=%q,path=%q`, code, method, path), ns)
}

// ServeHTTP writes all metrics.
func (m *Metrics) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	var buf bytes.Buffer
	version, revision, date := buildinfo.Get()
	gauge(&buf, "timestamp_authority_build_info",
		"A metric with a constant '1' value labeled by version, revision, branch, and goversion from which timestamp-authority was built.",
		fmt.Sprintf(`{build_date=%q,goversion=%q,revision=%q,version=%q}`, date, runtime.Version(), revision, version), 1)
	gauge(&buf, "timestamp_authority_certificate_valid_days_remaining",
		"Number of days remaining in validity period of signing certificate",
		"", time.Until(m.notAfter).Hours()/24)
	m.mu.Lock()
	for _, f := range m.families {
		f.write(&buf)
	}
	m.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Write(buf.Bytes()) //nolint:errcheck
}

// family is one metric with all its label combinations.
type family struct {
	name, help, kind string
	buckets          []float64 // upper bounds, for histograms
	series           map[string]*series
}

type series struct {
	count   uint64
	sum     float64
	buckets []uint64 // number of observations at or below each bound
}

func (f *family) observe(labels string, value float64) {
	s, ok := f.series[labels]
	if !ok {
		if f.series == nil {
			f.series = map[string]*series{}
		}
		s = &series{buckets: make([]uint64, len(f.buckets))}
		f.series[labels] = s
	}
	s.count++
	s.sum += value
	for i, bound := range f.buckets {
		if value <= bound {
			s.buckets[i]++
		}
	}
}

func (f *family) write(w io.Writer) {
	if len(f.series) == 0 {
		return
	}
	header(w, f.name, f.help, f.kind)
	for _, labels := range slices.Sorted(maps.Keys(f.series)) {
		s := f.series[labels]
		if f.kind == "counter" {
			fmt.Fprintf(w, "%s{%s} %d\n", f.name, labels, s.count)
			continue
		}
		if f.kind == "histogram" {
			for i, bound := range f.buckets {
				fmt.Fprintf(w, "%s_bucket{%s,le=\"%v\"} %d\n", f.name, labels, bound, s.buckets[i])
			}
			fmt.Fprintf(w, "%s_bucket{%s,le=\"+Inf\"} %d\n", f.name, labels, s.count)
		}
		fmt.Fprintf(w, "%s_sum{%s} %v\n", f.name, labels, s.sum)
		fmt.Fprintf(w, "%s_count{%s} %d\n", f.name, labels, s.count)
	}
}

func header(w io.Writer, name, help, kind string) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
}

func gauge(w io.Writer, name, help, labels string, value float64) {
	header(w, name, help, "gauge")
	fmt.Fprintf(w, "%s%s %v\n", name, labels, value)
}
