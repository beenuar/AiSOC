package server

// GET /metrics for the enrichment service, with the request metrics the
// alert rules read.
//
// This service had no /metrics, so the bundled Prometheus could not scrape
// it and none of the HTTP latency or error-rate rules covered it: a provider
// outage that turned every /enrich into a 502 was invisible to alerting.
// The series and labels match services/api: aisoc_http_requests_total and
// aisoc_http_request_duration_seconds, by method and route pattern.
//
// Rendered with the standard library rather than client_golang. The module
// does not otherwise depend on it, and two series in the text format do not
// justify a dependency tree in a service whose job is calling third parties.

import (
	"crypto/subtle"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

const (
	unmatchedEndpoint = "__unmatched__"
	requestsMetric    = "aisoc_http_requests_total"
	latencyMetric     = "aisoc_http_request_duration_seconds"
)

// latencyBuckets are client_golang's DefBuckets, so a dashboard comparing
// services compares like with like.
var latencyBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

type requestKey struct{ method, endpoint, status string }

type latencyKey struct{ method, endpoint string }

type histogram struct {
	counts []uint64 // per bucket, cumulative is computed at render
	sum    float64
	total  uint64
}

type requestMetrics struct {
	mu       sync.Mutex
	requests map[requestKey]uint64
	latency  map[latencyKey]*histogram
}

func newRequestMetrics() *requestMetrics {
	return &requestMetrics{requests: map[requestKey]uint64{}, latency: map[latencyKey]*histogram{}}
}

func (m *requestMetrics) observe(method, endpoint string, status int, seconds float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests[requestKey{method, endpoint, strconv.Itoa(status)}]++
	lk := latencyKey{method, endpoint}
	h := m.latency[lk]
	if h == nil {
		h = &histogram{counts: make([]uint64, len(latencyBuckets))}
		m.latency[lk] = h
	}
	for i, upper := range latencyBuckets {
		if seconds <= upper {
			h.counts[i]++
			break
		}
	}
	h.sum += seconds
	h.total++
}

// middleware records every request. It sits outside the recoverer, so a
// handler that panics is counted as the 500 the client receives.
func (m *requestMetrics) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		defer func() {
			status := ww.Status()
			if status == 0 {
				status = http.StatusOK
			}
			endpoint := unmatchedEndpoint
			if rctx := chi.RouteContext(r.Context()); rctx != nil && rctx.RoutePattern() != "" {
				endpoint = rctx.RoutePattern()
			}
			m.observe(r.Method, endpoint, status, time.Since(started).Seconds())
		}()
		next.ServeHTTP(ww, r)
	})
}

func escapeLabel(v string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v)
}

func formatFloat(v float64) string {
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// render writes the Prometheus text exposition format, sorted so two
// scrapes of the same state are byte-identical.
func (m *requestMetrics) render() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var b strings.Builder

	fmt.Fprintf(&b, "# HELP %s Total HTTP requests\n# TYPE %s counter\n", requestsMetric, requestsMetric)
	reqKeys := make([]requestKey, 0, len(m.requests))
	for k := range m.requests {
		reqKeys = append(reqKeys, k)
	}
	sort.Slice(reqKeys, func(i, j int) bool {
		return fmt.Sprint(reqKeys[i]) < fmt.Sprint(reqKeys[j])
	})
	for _, k := range reqKeys {
		fmt.Fprintf(&b, "%s{endpoint=\"%s\",method=\"%s\",status=\"%s\"} %d\n",
			requestsMetric, escapeLabel(k.endpoint), escapeLabel(k.method), k.status, m.requests[k])
	}

	fmt.Fprintf(&b, "# HELP %s HTTP request latency\n# TYPE %s histogram\n", latencyMetric, latencyMetric)
	latKeys := make([]latencyKey, 0, len(m.latency))
	for k := range m.latency {
		latKeys = append(latKeys, k)
	}
	sort.Slice(latKeys, func(i, j int) bool {
		return fmt.Sprint(latKeys[i]) < fmt.Sprint(latKeys[j])
	})
	for _, k := range latKeys {
		h := m.latency[k]
		labels := fmt.Sprintf("endpoint=\"%s\",method=\"%s\"", escapeLabel(k.endpoint), escapeLabel(k.method))
		var cumulative uint64
		for i, upper := range latencyBuckets {
			cumulative += h.counts[i]
			fmt.Fprintf(&b, "%s_bucket{%s,le=\"%s\"} %d\n", latencyMetric, labels, formatFloat(upper), cumulative)
		}
		fmt.Fprintf(&b, "%s_bucket{%s,le=\"+Inf\"} %d\n", latencyMetric, labels, h.total)
		fmt.Fprintf(&b, "%s_sum{%s} %s\n", latencyMetric, labels, formatFloat(h.sum))
		fmt.Fprintf(&b, "%s_count{%s} %d\n", latencyMetric, labels, h.total)
	}
	return b.String()
}

// devEnvironments mirrors the set services/ingest and services/api treat
// as development, where an unauthenticated scrape is allowed.
var devEnvironments = map[string]struct{}{"development": {}, "dev": {}, "local": {}, "demo": {}, "test": {}}

func isDevRuntime() bool {
	env := os.Getenv("ENV")
	if env == "" {
		env = os.Getenv("ENVIRONMENT")
	}
	_, ok := devEnvironments[strings.ToLower(strings.TrimSpace(env))]
	return ok
}

// handler serves the scrape under the rule services/api and services/ingest
// use: a bearer token when METRICS_TOKEN is set, and a refusal outside a
// development environment when it is not. Read per request, so a token
// injected after boot takes effect.
func (m *requestMetrics) handler(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(os.Getenv("METRICS_TOKEN"))
	refuse := ""
	if token != "" {
		presented := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if subtle.ConstantTimeCompare([]byte(presented), []byte(token)) != 1 {
			refuse = "invalid metrics token"
		}
	} else if !isDevRuntime() {
		refuse = "metrics endpoint requires METRICS_TOKEN outside development"
	}
	if refuse != "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
		http.Error(w, refuse, http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(m.render()))
}
