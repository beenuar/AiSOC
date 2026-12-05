package enricher

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestIP2LocationEnrichIP_ParsesGeoASNAndProxyContext(t *testing.T) {
	body := `{
      "ip": "1.2.3.4",
      "country_code": "AU",
      "country_name": "Australia",
      "region_name": "Queensland",
      "city_name": "Brisbane",
      "latitude": -27.46794,
      "longitude": 153.02809,
      "asn": "13335",
      "as": "Cloudflare Inc.",
      "isp": "Cloudflare, Inc.",
      "is_proxy": true,
      "proxy": {
        "proxy_type": "VPN",
        "is_vpn": true,
        "is_tor": false,
        "is_data_center": true,
        "is_public_proxy": false,
        "is_residential_proxy": false
      }
    }`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("key"); got != "k-123" {
			t.Errorf("expected key query param, got %q", got)
		}
		if got := r.URL.Query().Get("ip"); got != "1.2.3.4" {
			t.Errorf("expected ip query param, got %q", got)
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	c := NewIP2LocationClient("k-123")
	c.baseURL = srv.URL
	res, err := c.EnrichIP(context.Background(), "1.2.3.4")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res == nil || res.GeoLocation == nil {
		t.Fatal("expected geo result")
	}
	g := res.GeoLocation
	if g.CountryCode != "AU" || g.City != "Brisbane" || g.Region != "Queensland" {
		t.Errorf("geo fields not mapped: %+v", g)
	}
	if g.ASN != 13335 || g.ASOrg != "Cloudflare Inc." || g.ISP != "Cloudflare, Inc." {
		t.Errorf("network fields not mapped: asn=%d as=%q isp=%q", g.ASN, g.ASOrg, g.ISP)
	}
	if g.Latitude == 0 || g.Longitude == 0 {
		t.Errorf("coordinates not mapped: lat=%v lng=%v", g.Latitude, g.Longitude)
	}
	if !res.IsVPN || res.IsTOR || !res.IsDatacenter {
		t.Errorf("proxy flags not mapped: vpn=%v tor=%v dch=%v", res.IsVPN, res.IsTOR, res.IsDatacenter)
	}
	joined := strings.Join(res.Tags, ",")
	if !strings.Contains(joined, "proxy") || !strings.Contains(joined, "vpn") || !strings.Contains(joined, "hosting") {
		t.Errorf("tags not mapped: %v", res.Tags)
	}
	if res.RiskScore != 0 {
		t.Errorf("context-only provider must not contribute a risk score, got %v", res.RiskScore)
	}
}

func TestIP2LocationEnrichIP_FreeTierGeoOnly(t *testing.T) {
	// The free plan carries no isp and no proxy block — geo and ASN only.
	body := `{"ip":"8.8.8.8","country_code":"US","country_name":"United States",
	  "region_name":"California","city_name":"Mountain View",
	  "latitude":37.405992,"longitude":-122.078515,"asn":"15169","as":"Google LLC","is_proxy":false}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	c := NewIP2LocationClient("k")
	c.baseURL = srv.URL
	res, err := c.EnrichIP(context.Background(), "8.8.8.8")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.GeoLocation == nil || res.GeoLocation.ASN != 15169 {
		t.Fatalf("expected geo+ASN from the free tier, got %+v", res.GeoLocation)
	}
	if res.IsVPN || res.IsTOR || res.IsDatacenter || len(res.Tags) != 0 {
		t.Errorf("free tier must set no proxy context: %+v tags=%v", res, res.Tags)
	}
}

func TestIP2LocationEnrichIP_NoKeyIsNoOp(t *testing.T) {
	c := NewIP2LocationClient("")
	res, err := c.EnrichIP(context.Background(), "8.8.8.8")
	if res != nil || err != nil {
		t.Fatalf("expected no-op without a key, got res=%v err=%v", res, err)
	}
}

func TestIP2LocationEnrichIP_404IsAbsenceNotError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	c := NewIP2LocationClient("k")
	c.baseURL = srv.URL
	res, err := c.EnrichIP(context.Background(), "8.8.8.8")
	if res != nil || err != nil {
		t.Fatalf("404 should be (nil, nil), got res=%v err=%v", res, err)
	}
}

func TestIP2LocationErrors_NeverCarryTheKey(t *testing.T) {
	// The key travels as a query parameter (the API documents no header
	// form), so every error path must scrub it — a wrapped *url.Error
	// stringifies the full URL it failed on.
	const secret = "k-SECRET-KEY"

	// Transport error: a server that closes without answering.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, _ := w.(http.Hijacker).Hijack()
		_ = conn.Close()
	}))
	c := NewIP2LocationClient(secret)
	c.baseURL = srv.URL
	_, err := c.EnrichIP(context.Background(), "8.8.8.8")
	srv.Close()
	if err == nil {
		t.Fatal("expected a transport error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("transport error leaked the key: %v", err)
	}

	// HTTP error body that echoes the request URL (hostile/buggy proxy).
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("denied for " + r.URL.String()))
	}))
	defer srv2.Close()
	c2 := NewIP2LocationClient(secret)
	c2.baseURL = srv2.URL
	_, err = c2.EnrichIP(context.Background(), "8.8.8.8")
	if err == nil {
		t.Fatal("expected an HTTP error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("HTTP error leaked the key: %v", err)
	}
}

// TestIP2LocationTransportErrorNeverCarriesTheKey pins the vendor-mandated
// query-string credential to the error boundary: ip2location.io documents no
// header form, a *url.Error stringifies the URL it failed on, and this class
// has recurred three times in this package (Shodan, Anomali, DomainTools).
// The transport error must carry neither the raw nor the query-escaped key —
// in its text or in any *url.Error unwrapped from it — while the chain stays
// unwrappable for errors.As callers.
func TestIP2LocationTransportErrorNeverCarriesTheKey(t *testing.T) {
	const key = "sk-live-SECRET+key/value"
	c := NewIP2LocationClient(key)
	c.baseURL = "http://127.0.0.1:1" // nothing listens: dial error carries the URL
	c.httpClient.Timeout = 200 * time.Millisecond

	_, err := c.EnrichIP(context.Background(), "8.8.8.8")
	if err == nil {
		t.Fatal("expected a transport error from a closed port")
	}
	text := err.Error()
	for name, needle := range map[string]string{"raw": key, "query-escaped": url.QueryEscape(key)} {
		if strings.Contains(text, needle) {
			t.Fatalf("transport error text carries the %s key: %q", name, text)
		}
	}
	var uerr *url.Error
	if !errors.As(err, &uerr) {
		t.Fatal("the chain must stay unwrappable: errors.As found no *url.Error")
	}
	if strings.Contains(uerr.URL, key) || strings.Contains(uerr.URL, url.QueryEscape(key)) {
		t.Fatalf("the unwrapped url.Error still carries the key: %q", uerr.URL)
	}
	if !strings.Contains(uerr.URL, "key=REDACTED") {
		t.Fatalf("expected the redaction marker in the unwrapped URL, got %q", uerr.URL)
	}
}
