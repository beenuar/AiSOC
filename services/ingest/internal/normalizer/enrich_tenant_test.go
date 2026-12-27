package normalizer

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/beenuar/aisoc/services/ingest/internal/activity"
)

// services/enrichment answers a service token with no X-AiSOC-Tenant-ID 403
// (tenantauth.go:368-373). The activity projection's IP lookup must declare
// the event's own tenant or it never enriches anything.
func TestIPEnrichmentDeclaresTheEventTenant(t *testing.T) {
	const tenant = "11111111-1111-1111-1111-111111111111"
	var refused atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer svc" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Header.Get("X-AiSOC-Tenant-ID") != tenant {
			refused.Add(1)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"risk_score":   10.0,
			"geo_location": map[string]any{"country": "United States", "country_code": "US", "asn": 15169, "as_org": "Google"},
		})
	}))
	defer srv.Close()

	n := newLenientNormalizer()
	n.ipEnricher = activity.NewIPEnricher(srv.URL, "svc", time.Minute, time.Second)
	ev, err := n.Normalize(&RawEvent{
		ConnectorID: "c-1", ConnectorType: "zscaler", TenantID: tenant,
		ReceivedAt: "2026-12-26T00:00:00Z",
		Payload: map[string]interface{}{
			"source": "zscaler", "severity": "medium", "title": "web request",
			"raw_event": map[string]interface{}{"id": "1"}, "src_ip": "8.8.8.8",
		},
	})
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	act := ev.OcsfEvent["activity"].(activity.Activity)
	if refused.Load() != 0 {
		t.Errorf("enrichment refused %d call(s): the lookup did not declare the event's tenant", refused.Load())
	}
	if act.Location.CountryCode != "US" || act.Location.ASN != 15169 {
		t.Errorf("public IP not enriched: %+v", act.Location)
	}
}
