package normalizer

import "testing"

// Issue #2139 — the observed-URL leg of the canonical envelope.
//
// A retro-hunt matches URL indicators against the lake's `url` column, which
// the fusion writer fills from OCSF `http_request.url.text`. This file pins
// the one hop in between: a connector's `http_url` envelope key reaches that
// path, and the long-standing `url` envelope key — which three connectors
// use for a console *permalink* — deliberately does not.

func canonicalEnvelope(extra map[string]interface{}) *RawEvent {
	payload := map[string]interface{}{
		"source":      "netskope",
		"raw_event":   map[string]interface{}{"vendor": "row"},
		"title":       "Malware detected",
		"external_id": "a-1",
		"severity":    "high",
	}
	for k, v := range extra {
		payload[k] = v
	}
	return &RawEvent{
		ConnectorID:   "conn-url-1",
		ConnectorType: "netskope",
		TenantID:      "11111111-1111-1111-1111-111111111111",
		ReceivedAt:    "2026-11-30T10:00:00Z",
		Payload:       payload,
	}
}

func httpRequestURLText(ocsf map[string]interface{}) (string, bool) {
	v := getNestedField(ocsf, "http_request.url.text")
	s, ok := v.(string)
	return s, ok
}

func TestHttpUrlReachesTheCanonicalOcsfPath(t *testing.T) {
	ocsf := normalizeOrFail(t, newLenientNormalizer(), canonicalEnvelope(map[string]interface{}{
		"http_url": "https://evil.example.invalid/payload?id=42",
	}))
	got, ok := httpRequestURLText(ocsf)
	if !ok || got != "https://evil.example.invalid/payload?id=42" {
		t.Fatalf("http_request.url.text = %v (ok=%v), want the connector's http_url verbatim", got, ok)
	}
}

func TestThePermalinkUrlKeyDoesNotReachTheObservedUrlPath(t *testing.T) {
	// `url` on the envelope is a console permalink for ExtraHop, GitLab and
	// Vectra. It must never be read as an observed URL: a vendor UI link in
	// the lake's url column is junk wearing telemetry's clothes.
	ocsf := normalizeOrFail(t, newLenientNormalizer(), canonicalEnvelope(map[string]interface{}{
		"url": "https://console.vendor.example.invalid/detections/123",
	}))
	if got, ok := httpRequestURLText(ocsf); ok {
		t.Fatalf("http_request.url.text = %q, want absent when only a permalink `url` key is present", got)
	}
}

func TestAnEmptyHttpUrlIsAbsenceNotAnEmptyObservation(t *testing.T) {
	ocsf := normalizeOrFail(t, newLenientNormalizer(), canonicalEnvelope(map[string]interface{}{
		"http_url": "",
	}))
	if got, ok := httpRequestURLText(ocsf); ok {
		t.Fatalf("http_request.url.text = %q, want absent for an empty http_url", got)
	}
}

func TestANonStringHttpUrlIsSkippedRatherThanWritten(t *testing.T) {
	// firstIdentityString's string requirement is what protects the slot: a
	// connector bug that puts an object under http_url must not write a map
	// where the lake writer and the entity surfaces expect a scalar.
	ocsf := normalizeOrFail(t, newLenientNormalizer(), canonicalEnvelope(map[string]interface{}{
		"http_url": map[string]interface{}{"nested": "junk"},
	}))
	if got, ok := httpRequestURLText(ocsf); ok {
		t.Fatalf("http_request.url.text = %q, want absent for a non-string http_url", got)
	}
}

func TestAVendorProfileEventWithHttpUrlAlsoMapsIt(t *testing.T) {
	// The aliases run for every profile, filling only empty slots, so a
	// pushed payload that reaches a vendor profile keeps the same behaviour
	// as a canonical envelope.
	ocsf := normalizeOrFail(t, newLenientNormalizer(), &RawEvent{
		ConnectorID:   "conn-url-2",
		ConnectorType: "crowdstrike",
		TenantID:      "11111111-1111-1111-1111-111111111111",
		ReceivedAt:    "2026-11-30T10:00:00Z",
		Payload: map[string]interface{}{
			"title":    "EDR detection",
			"severity": "high",
			"http_url": "https://evil.example.invalid/second-stage",
		},
	})
	got, ok := httpRequestURLText(ocsf)
	if !ok || got != "https://evil.example.invalid/second-stage" {
		t.Fatalf("http_request.url.text = %v (ok=%v), want the pushed http_url", got, ok)
	}
}
