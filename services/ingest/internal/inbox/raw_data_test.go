package inbox

import (
	"encoding/json"
	"strings"
	"testing"
)

// The original vendor payload must survive the projection. The connector
// path preserves it in normalizer.Normalize (`ocsf["raw_data"] = json.Marshal(
// raw.Payload)`); the inbox path builds its OCSF event in Apply() instead of
// going through Normalize, so it has to do the same itself.
//
// The regression this pins: a Vault audit device posts
// {"type":...,"auth":{...},"request":{...},"response":{...}}, which matches no
// field in generic-json.yaml. Without raw_data the event landed with an empty
// body, severity Unknown, and an empty raw_payload column in the lake — the
// event existed and carried nothing. Measured on mainboss 2026-12-06:
// 187 events over 3 minutes, every one of them empty.
//
// generic-json.yaml's own header states the intent:
// "Pulls common-shape fields if present and stamps everything else as
// raw_data so detection content can still pivot."

func TestApply_PreservesUnmappedPayloadAsRawData(t *testing.T) {
	tmpl := &Template{
		ID:          "generic-json",
		VendorName:  "Generic",
		ProductName: "Generic JSON",
		ClassUID:    2001,
		ClassName:   "Security Finding",
		ActivityID:  1,
		// generic-json.yaml sets this: it is the "keep everything"
		// fallback, so a source matching no field still lands with its
		// payload attached.
		RetainRawData: true,
		FieldMap: map[string]string{
			"title":     "finding.title",
			"message":   "message",
			"severity":  "severity",
			"timestamp": "timestamp",
		},
		SeverityField: "severity",
		SeverityMap:   map[string]int{"info": 1, "critical": 5},
		TimeField:     "timestamp",
		MessageField:  "message",
	}

	// A real Vault audit-device line: none of these fields are mapped.
	payload := map[string]any{
		"type": "response",
		"auth": map[string]any{
			"display_name": "kubernetes-vault-vault-applier",
			"policies":     []any{"vault-applier"},
		},
		"request": map[string]any{
			"id":        "d53d5631-da98-ecd6-3e88-101f76e07f80",
			"operation": "update",
			"path":      "sys/policies/acl/vault-applier",
		},
		"response": map[string]any{
			"data": map[string]any{"keys": []any{"rules"}},
		},
	}

	ocsf := tmpl.Apply(payload, "tenant-1", "inbox:generic-json", "2026-12-06T07:37:09Z")

	raw, ok := ocsf["raw_data"].(string)
	if !ok {
		t.Fatalf("raw_data = %T, want a JSON string; the vendor payload was dropped", ocsf["raw_data"])
	}
	if raw == "" {
		t.Fatal("raw_data is empty; the vendor payload was dropped")
	}

	// The preserved payload must round-trip: this is what the lake's
	// raw_payload column stores and what a hunt pivots on.
	var back map[string]any
	if err := json.Unmarshal([]byte(raw), &back); err != nil {
		t.Fatalf("raw_data is not valid JSON: %v", err)
	}
	req, ok := back["request"].(map[string]any)
	if !ok {
		t.Fatalf("raw_data lost the request object: %s", raw)
	}
	if req["path"] != "sys/policies/acl/vault-applier" {
		t.Errorf("raw_data request.path = %v, want the audit path", req["path"])
	}
	if back["type"] != "response" {
		t.Errorf("raw_data type = %v, want response", back["type"])
	}
}

// A template that maps some fields still keeps the whole payload: raw_data
// is the original, not the projection.
func TestApply_RawDataIsTheOriginalNotTheProjection(t *testing.T) {
	tmpl := newTestTemplate()
	tmpl.RetainRawData = true
	payload := map[string]any{
		"event": map[string]any{
			"id":          "INC-1",
			"title":       "Something happened",
			"urgency":     "high",
			"occurred_at": "2026-12-06T07:37:09Z",
			"extra":       "kept",
		},
	}

	ocsf := tmpl.Apply(payload, "tenant-1", "inbox:pagerduty", "2026-12-06T07:37:09Z")

	raw, ok := ocsf["raw_data"].(string)
	if !ok {
		t.Fatalf("raw_data = %T, want a JSON string", ocsf["raw_data"])
	}
	var back map[string]any
	if err := json.Unmarshal([]byte(raw), &back); err != nil {
		t.Fatalf("raw_data is not valid JSON: %v", err)
	}
	evt, ok := back["event"].(map[string]any)
	if !ok {
		t.Fatalf("raw_data lost the event object: %s", raw)
	}
	if evt["extra"] != "kept" {
		t.Errorf("raw_data dropped the unmapped vendor field: %s", raw)
	}
}

// A template whose field map is a SELECTION must NOT get the raw payload:
// the unmapped fields are absent on purpose. The agentmetry template maps
// account.domain / account.source / account.organization_id and
// deliberately does not map account.email, account.account_id,
// account.user_id or account.future_credential — those claims must not
// reach the normalized output.
//
// This is the counterpart to the generic-json case: raw_data is opt-in, and
// a template that does not ask for it does not get it.
func TestApply_DoesNotAddRawDataWhenTheTemplateDidNotAskForIt(t *testing.T) {
	tmpl := &Template{
		ID:          "agentmetry",
		VendorName:  "Agentmetry",
		ProductName: "Agentmetry",
		ClassUID:    6003,
		ClassName:   "API Activity",
		ActivityID:  1,
		FieldMap: map[string]string{
			"account.domain": "finding.evidence.agentmetry.account.domain",
		},
		// RetainRawData deliberately unset.
	}

	payload := map[string]any{
		"account": map[string]any{
			"domain":   "accounts.example",
			"email":    "invented-person@accounts.example",
			"user_id":  "synthetic-user-id",
			"secret":   "synthetic-secret-do-not-copy",
		},
	}

	ocsf := tmpl.Apply(payload, "tenant-1", "inbox:agentmetry", "2026-12-06T07:37:09Z")

	if _, present := ocsf["raw_data"]; present {
		t.Error("raw_data was added without the template asking for it")
	}
	wire, err := json.Marshal(ocsf)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, excluded := range []string{"invented-person@", "synthetic-user-id", "synthetic-secret-do-not-copy"} {
		if strings.Contains(string(wire), excluded) {
			t.Errorf("unselected account data reached normalized output: %s", excluded)
		}
	}
}
