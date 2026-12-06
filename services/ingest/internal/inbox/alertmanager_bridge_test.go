package inbox

import (
	"encoding/json"
	"strings"
	"testing"
)

// The Prometheus -> AiSOC bridge. Alertmanager's webhook notifier posts a
// single v4 Message object (prometheus/alertmanager/notify/webhook/
// webhook.go):
//
//	{"receiver","status","alerts":[...],"groupLabels","commonLabels",
//	 "commonAnnotations","externalURL","version":"4","groupKey",
//	 "truncatedAlerts"}
//
// It is ONE object, so the inbox's decodeJSONEvents treats it as ONE event.
// Under generic-json the alert fields live under commonLabels / alerts[] /
// commonAnnotations — none of which generic-json maps — so the event is only
// useful if the payload is preserved.
//
// This is the same defect that made the Vault audit sidecar's events land
// empty: 187 events in 3 minutes, every one with severity Unknown and an
// empty raw_payload column in the lake.
//
// The payload below is the live shape, captured from the running
// Alertmanager's own /api/v2/alerts on 2026-12-06 (alertname
// ArgocdAppDegraded, namespace argocd, severity warning).

const alertmanagerWebhookPayload = `{
  "receiver": "aisoc-inbox",
  "status": "firing",
  "alerts": [
    {
      "status": "firing",
      "labels": {
        "alertname": "ArgocdAppDegraded",
        "application": "secsols-qdrant",
        "namespace": "argocd",
        "severity": "warning"
      },
      "annotations": {
        "description": "ArgoCD Application secsols-qdrant (project default) has been Degraded for 15m.",
        "summary": "ArgoCD app secsols-qdrant is Degraded"
      },
      "startsAt": "2026-12-06T07:12:18.515Z",
      "endsAt": "2026-12-06T07:56:48.515Z",
      "generatorURL": "http://kube-prometheus-stack-prometheus.monitoring:9090/graph?g0.expr=argocd_app_info",
      "fingerprint": "0145109bb4032bc7"
    }
  ],
  "groupLabels": {"alertname": "ArgocdAppDegraded", "namespace": "argocd"},
  "commonLabels": {
    "alertname": "ArgocdAppDegraded",
    "application": "secsols-qdrant",
    "namespace": "argocd",
    "severity": "warning"
  },
  "commonAnnotations": {
    "description": "ArgoCD Application secsols-qdrant (project default) has been Degraded for 15m.",
    "summary": "ArgoCD app secsols-qdrant is Degraded"
  },
  "externalURL": "http://alertmanager-operated.monitoring.svc.cluster.local:9093",
  "version": "4",
  "groupKey": "{}:{alertname=\"ArgocdAppDegraded\", namespace=\"argocd\"}",
  "truncatedAlerts": 0
}`

// The alert survives into the event. This is the whole point of the
// bridge: the alert fields are only reachable through the preserved
// payload, because generic-json maps none of them.
func TestAlertmanagerWebhookPayloadKeepsTheAlert(t *testing.T) {
	r := NewRegistry()
	if err := r.LoadEmbedded(); err != nil {
		t.Fatalf("LoadEmbedded failed: %v", err)
	}
	tmpl, err := r.Get("generic-json")
	if err != nil {
		t.Fatalf("generic-json not embedded: %v", err)
	}
	// The template must have opted in — otherwise the alert is dropped.
	if !tmpl.RetainRawData {
		t.Fatal("generic-json does not retain raw data; an unmapped source loses its payload")
	}

	var payload map[string]any
	if err := json.Unmarshal([]byte(alertmanagerWebhookPayload), &payload); err != nil {
		t.Fatalf("payload is not valid JSON: %v", err)
	}

	ocsf := tmpl.Apply(payload, "tenant-1", "inbox:generic-json", "2026-12-06T08:11:22.285Z")

	raw, ok := ocsf["raw_data"].(string)
	if !ok {
		t.Fatalf("raw_data = %T, want a JSON string; the alert was dropped", ocsf["raw_data"])
	}
	for _, want := range []string{
		"ArgocdAppDegraded",
		"secsols-qdrant",
		"argocd",
		"ArgoCD app secsols-qdrant is Degraded",
	} {
		if !strings.Contains(raw, want) {
			t.Errorf("raw_data lost %q", want)
		}
	}
}

// The payload is preserved verbatim, so a hunt can pivot on any label the
// alert carried — not only the ones generic-json happens to map.
func TestAlertmanagerWebhookPayloadKeepsEveryLabel(t *testing.T) {
	r := NewRegistry()
	if err := r.LoadEmbedded(); err != nil {
		t.Fatalf("LoadEmbedded failed: %v", err)
	}
	tmpl, err := r.Get("generic-json")
	if err != nil {
		t.Fatalf("generic-json not embedded: %v", err)
	}

	var payload map[string]any
	if err := json.Unmarshal([]byte(alertmanagerWebhookPayload), &payload); err != nil {
		t.Fatalf("payload is not valid JSON: %v", err)
	}
	ocsf := tmpl.Apply(payload, "tenant-1", "inbox:generic-json", "2026-12-06T08:11:22.285Z")

	var back map[string]any
	if err := json.Unmarshal([]byte(ocsf["raw_data"].(string)), &back); err != nil {
		t.Fatalf("raw_data is not valid JSON: %v", err)
	}
	common, ok := back["commonLabels"].(map[string]any)
	if !ok {
		t.Fatalf("raw_data lost commonLabels: %v", back)
	}
	if common["alertname"] != "ArgocdAppDegraded" {
		t.Errorf("commonLabels.alertname = %v, want ArgocdAppDegraded", common["alertname"])
	}
	alerts, ok := back["alerts"].([]any)
	if !ok || len(alerts) != 1 {
		t.Fatalf("raw_data lost the alerts array: %v", back["alerts"])
	}
	first, ok := alerts[0].(map[string]any)
	if !ok {
		t.Fatalf("alerts[0] is not an object: %v", alerts[0])
	}
	if first["fingerprint"] != "0145109bb4032bc7" {
		t.Errorf("alerts[0].fingerprint = %v, want the alert fingerprint", first["fingerprint"])
	}
}
