package server

// Request metrics under the names the alert rules and SLOs query.
//
// infra/docker/alerts/slo.rules.yml holds an error-budget and a latency
// alert for job="aisoc-ingest", written against aisoc_http_requests_total
// and aisoc_http_request_duration_seconds. Only services/api declared those
// series, so ingest's alerts evaluated an empty vector and could never fire
// on the pipeline's front door. The labels match services/api exactly.
//
// endpoint is the matched chi route pattern, never the raw path, so a
// caller requesting random URLs cannot mint a time series per request; a
// request that matched no route shares the "__unmatched__" series.

import (
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

const unmatchedEndpoint = "__unmatched__"

var (
	httpRequests = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "aisoc_http_requests_total",
		Help: "Total HTTP requests",
	}, []string{"method", "endpoint", "status"})
	httpLatency = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "aisoc_http_request_duration_seconds",
		Help:    "HTTP request latency",
		Buckets: prometheus.DefBuckets,
	}, []string{"method", "endpoint"})
)

// httpMetrics records every request. It sits outside the recoverer, so a
// handler that panics is counted as the 500 the client receives.
func httpMetrics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		defer func() {
			status := ww.Status()
			if status == 0 {
				// Nothing was written; net/http answers 200 in that case.
				status = http.StatusOK
			}
			endpoint := unmatchedEndpoint
			if rctx := chi.RouteContext(r.Context()); rctx != nil {
				if pattern := rctx.RoutePattern(); pattern != "" {
					endpoint = pattern
				}
			}
			httpRequests.WithLabelValues(r.Method, endpoint, strconv.Itoa(status)).Inc()
			httpLatency.WithLabelValues(r.Method, endpoint).Observe(time.Since(started).Seconds())
		}()
		next.ServeHTTP(ww, r)
	})
}
