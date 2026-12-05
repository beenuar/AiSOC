package normalizer

import (
	"strconv"
	"testing"
)

// A field map destination like `file.fingerprints[0].value` declares a list:
// the value belongs to element 0 of `file.fingerprints`. The promoter and the
// lake writer both read `file.fingerprints` as a []-of-{value}, so the setter
// must build that list — not a sibling map keyed by the literal string
// "fingerprints[0]", which is what a dot-only setter produces and which leaves
// `file.fingerprints` absent. These assertions read the concrete structure the
// way the promoter does, not through getNestedField (whose own dot-only walk
// hid the bug symmetrically).

func fingerprintList(t *testing.T, ocsf map[string]interface{}) []interface{} {
	t.Helper()
	file, ok := ocsf["file"].(map[string]interface{})
	if !ok {
		t.Fatalf("ocsf.file is %T, want map[string]interface{}", ocsf["file"])
	}
	fps, ok := file["fingerprints"].([]interface{})
	if !ok {
		t.Fatalf("file.fingerprints is %T, want []interface{} (a real list)", file["fingerprints"])
	}
	return fps
}

func TestSetNestedFieldBuildsListForIndexedPath(t *testing.T) {
	m := map[string]interface{}{}
	setNestedField(m, "file.fingerprints[0].value", "deadbeef")

	file, ok := m["file"].(map[string]interface{})
	if !ok {
		t.Fatalf("file is %T, want map", m["file"])
	}
	if _, literal := file["fingerprints[0]"]; literal {
		t.Fatalf("setter wrote a literal \"fingerprints[0]\" key instead of a list")
	}
	fps, ok := file["fingerprints"].([]interface{})
	if !ok || len(fps) != 1 {
		t.Fatalf("file.fingerprints = %#v, want a 1-element list", file["fingerprints"])
	}
	elem, ok := fps[0].(map[string]interface{})
	if !ok || elem["value"] != "deadbeef" {
		t.Fatalf("fingerprints[0] = %#v, want {value: deadbeef}", fps[0])
	}

	// And getNestedField reads the indexed path back symmetrically.
	if got := getNestedField(m, "file.fingerprints[0].value"); got != "deadbeef" {
		t.Errorf("getNestedField(file.fingerprints[0].value) = %v, want deadbeef", got)
	}
}

// crowdstrike_falcon maps SHA256HashData -> file.fingerprints[0].value. The
// hash must land as the first fingerprint's value in a real list, so the
// promoter's _first_file_hash (which reads file.fingerprints[0].value) lifts
// it and the EDR file hash becomes a typed IOC.
func TestCrowdStrikeProfileLiftsSha256ToFingerprintList(t *testing.T) {
	n := newTestNormalizer()
	const sha = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2"
	ev, err := n.Normalize(&RawEvent{
		ConnectorID:   "conn-1",
		ConnectorType: "crowdstrike_falcon",
		TenantID:      "11111111-1111-1111-1111-111111111111",
		ReceivedAt:    "2026-09-23T00:00:00Z",
		Payload: map[string]interface{}{
			"event_simpleName": "ProcessRollup2",
			"ComputerName":     "WIN-01",
			"SHA256HashData":   sha,
			"timestamp":        "2026-09-23T00:00:00Z",
		},
	})
	if err != nil {
		t.Fatalf("Normalize error: %v", err)
	}
	fps := fingerprintList(t, ev.OcsfEvent)
	if len(fps) != 1 {
		t.Fatalf("file.fingerprints has %d entries, want 1", len(fps))
	}
	elem, ok := fps[0].(map[string]interface{})
	if !ok || elem["value"] != sha {
		t.Errorf("file.fingerprints[0] = %#v, want {value: %s}", fps[0], sha)
	}
}

// The honeytoken profile maps honeytoken_id -> finding.related_events[0].uid,
// the same indexed-list destination. It must build a real list too.
func TestHoneytokenRelatedEventBuildsList(t *testing.T) {
	n := newTestNormalizer()
	const id = "7f1a0f1e-0000-4000-8000-000000000001"
	ev, err := n.Normalize(&RawEvent{
		ConnectorID:   "00000000-0000-0000-0000-000000686f6e",
		ConnectorType: "honeytoken",
		TenantID:      "11111111-1111-1111-1111-111111111111",
		ReceivedAt:    "2026-11-05T00:00:00Z",
		Payload: map[string]interface{}{
			"token_name":    "decoy",
			"trigger_id":    "t-1",
			"honeytoken_id": id,
		},
	})
	if err != nil {
		t.Fatalf("Normalize error: %v", err)
	}
	finding, ok := ev.OcsfEvent["finding"].(map[string]interface{})
	if !ok {
		t.Fatalf("finding is %T, want map", ev.OcsfEvent["finding"])
	}
	if _, literal := finding["related_events[0]"]; literal {
		t.Fatalf("wrote a literal \"related_events[0]\" key instead of a list")
	}
	events, ok := finding["related_events"].([]interface{})
	if !ok || len(events) != 1 {
		t.Fatalf("finding.related_events = %#v, want a 1-element list", finding["related_events"])
	}
	elem, ok := events[0].(map[string]interface{})
	if !ok || elem["uid"] != id {
		t.Errorf("related_events[0] = %#v, want {uid: %s}", events[0], id)
	}
}

func TestSetNestedFieldListIndexIsCapped(t *testing.T) {
	// A typo'd destination like fingerprints[999999999] must not allocate a
	// billion-slot slice — past the cap the write is dropped entirely, the
	// same contract as a malformed segment: never a guess.
	m := map[string]interface{}{}
	setNestedField(m, "file.fingerprints[999999999].value", "abc")
	if _, ok := m["file"]; ok {
		t.Fatalf("a destination past the index cap must write nothing, got %v", m)
	}

	// The cap itself is inclusive and generous headroom over real profiles.
	setNestedField(m, "list["+strconv.Itoa(maxFieldMapListIndex)+"]", "edge")
	if got := len(m["list"].([]interface{})); got != maxFieldMapListIndex+1 {
		t.Fatalf("inclusive cap: want len %d, got %d", maxFieldMapListIndex+1, got)
	}
}
