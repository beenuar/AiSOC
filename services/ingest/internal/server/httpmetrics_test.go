// The SLO alerts for job="aisoc-ingest" read request metrics ingest emits.
//
// Drives the real router and reads the real /metrics, the same bytes the
// bundled Prometheus scrapes.
package server

import (
	"strings"
	"testing"
)

func TestRequestsAreCountedByRoutePatternAndScraped(t *testing.T) {
	t.Setenv("METRICS_TOKEN", "")
	t.Setenv("ENV", "development")
	router := metricsRouter(t)

	if rec := get(t, router, "/livez", ""); rec.Code != 200 {
		t.Fatalf("/livez returned %d", rec.Code)
	}
	get(t, router, "/no/such/route/4f1c", "")
	body := get(t, router, "/metrics", "").Body.String()

	for _, want := range []string{
		`aisoc_http_requests_total{endpoint="/livez",method="GET",status="200"}`,
		`aisoc_http_requests_total{endpoint="__unmatched__",method="GET",status="404"}`,
		`aisoc_http_request_duration_seconds_bucket{endpoint="/livez",method="GET",le=`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape is missing %s", want)
		}
	}
	if strings.Contains(body, "4f1c") {
		t.Errorf("an unknown path minted its own series")
	}
}
