// The enrichment service answers a Prometheus scrape with the request
// metrics the alert rules read, and refuses an anonymous one outside
// development. Drives the real router built by New.
package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/beenuar/aisoc/enrichment/internal/handler"
)

func get(t *testing.T, router http.Handler, path, authorization string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func router(t *testing.T) http.Handler {
	t.Helper()
	return New("0", handler.New(nil, nil)).httpServer.Handler
}

func TestRequestsAreCountedByRoutePatternAndScraped(t *testing.T) {
	t.Setenv("METRICS_TOKEN", "")
	t.Setenv("ENV", "development")
	r := router(t)

	if rec := get(t, r, "/health", ""); rec.Code != http.StatusOK {
		t.Fatalf("/health returned %d", rec.Code)
	}
	get(t, r, "/no/such/route/4f1c", "")
	rec := get(t, r, "/metrics", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("/metrics returned %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`aisoc_http_requests_total{endpoint="/health",method="GET",status="200"} 1`,
		`aisoc_http_requests_total{endpoint="__unmatched__",method="GET",status="404"} 1`,
		`aisoc_http_request_duration_seconds_bucket{endpoint="/health",method="GET",le="+Inf"} 1`,
		`aisoc_http_request_duration_seconds_count{endpoint="/health",method="GET"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape is missing %q\n%s", want, body)
		}
	}
	if strings.Contains(body, "4f1c") {
		t.Errorf("an unknown path minted its own series")
	}
}

func TestScrapeIsRefusedWithoutTheToken(t *testing.T) {
	t.Setenv("METRICS_TOKEN", "s3cret")
	r := router(t)
	if rec := get(t, r, "/metrics", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous scrape with METRICS_TOKEN set returned %d", rec.Code)
	}
	if rec := get(t, r, "/metrics", "Bearer s3cret"); rec.Code != http.StatusOK {
		t.Fatalf("scrape with the token returned %d", rec.Code)
	}

	t.Setenv("METRICS_TOKEN", "")
	t.Setenv("ENV", "production")
	t.Setenv("ENVIRONMENT", "production")
	if rec := get(t, r, "/metrics", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous scrape in production with no token returned %d", rec.Code)
	}
}
