package normalizer

// AiSOC's own agents report their model and tool calls to ingest as
// connector_type "ai_runtime" (services/agents/app/core/self_observation.py).
// This is the middle link of a three-part chain:
//
//  1. services/agents/tests/test_self_observation.py checks that the events in
//     testdata/agent_self_observation are what the agents' builders produce.
//  2. This test normalizes each of them through the real ai_runtime profile
//     and pins the OCSF fields the fusion side reads: class, activity,
//     status, product, and the event carried whole in raw_data.
//  3. services/fusion/tests/test_agent_self_observation_rules.py builds the
//     fusion message in exactly that shape from the same fixtures and runs it
//     through the real detection engine.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

const selfObservationTenant = "11111111-1111-1111-1111-111111111111"

func TestAgentSelfObservationNormalizesThroughTheAIRuntimeProfile(t *testing.T) {
	inputs, err := filepath.Glob(filepath.Join("testdata", "agent_self_observation", "*.json"))
	if err != nil || len(inputs) == 0 {
		t.Fatalf("no self-observation fixtures found: %v", err)
	}
	sort.Strings(inputs)
	n := newTestNormalizer()

	for _, path := range inputs {
		name := strings.TrimSuffix(filepath.Base(path), ".json")
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var payload map[string]interface{}
			if err := json.Unmarshal(raw, &payload); err != nil {
				t.Fatal(err)
			}
			ev, err := n.Normalize(&RawEvent{
				ConnectorID:   "5f0c6a52-6a5e-5d0e-9d0a-000000000000",
				ConnectorType: "ai_runtime",
				TenantID:      selfObservationTenant,
				ReceivedAt:    "2026-12-22T00:00:00Z",
				Payload:       payload,
			})
			if err != nil {
				t.Fatalf("strict normalizer refused a self-observation event: %v", err)
			}
			ocsf := ev.OcsfEvent

			if ocsf["class_uid"] != 6003 {
				t.Errorf("class_uid = %v, want 6003: routine agent activity stays in the lake", ocsf["class_uid"])
			}
			if got := ocsf["activity_name"]; got != payload["tool_name"] {
				t.Errorf("activity_name = %v, want the tool name %v", got, payload["tool_name"])
			}
			if got := ocsf["status_detail"]; got != payload["outcome"] {
				t.Errorf("status_detail = %v, want the outcome %v", got, payload["outcome"])
			}
			rawData, _ := ocsf["raw_data"].(string)
			var carried map[string]interface{}
			if err := json.Unmarshal([]byte(rawData), &carried); err != nil {
				t.Fatalf("raw_data is not the event as JSON: %v", err)
			}
			if !reflect.DeepEqual(carried["prompt_secret_kinds"], payload["prompt_secret_kinds"]) {
				t.Errorf("raw_data lost prompt_secret_kinds: %v", carried["prompt_secret_kinds"])
			}

			product, _ := ocsf["metadata"].(map[string]interface{})["product"].(OcsfProduct)
			if product.Name != "AI Runtime" {
				t.Errorf("metadata.product.name = %q, want %q: the fusion test replays that product", product.Name, "AI Runtime")
			}
			if carried["outcome"] != payload["outcome"] {
				t.Errorf("raw_data lost outcome: %v", carried["outcome"])
			}
		})
	}
}
