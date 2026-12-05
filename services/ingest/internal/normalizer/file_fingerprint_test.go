package normalizer

import "testing"

// A canonical EDR envelope carries the file hash as the primary IOC, emitted
// under sha256 / sha1 / md5 (or a generic file_hash). OCSF models it as
// file.fingerprints — a LIST of {algorithm_id, value} — which the fusion
// promoter (_first_file_hash) and the lake writer (_first_hash) both read as
// the first element's value.
//
// Before this, the EDR connectors lifted the hash into the canonical envelope
// but ingest projected nothing: no canonical alias maps a hash, and the alias
// mechanism could not build it anyway (setNestedField had no list syntax at
// the time, so a "file.fingerprints[0].value" destination wrote a literal
// key, never a list — it has since learned `name[index]` segments). So
// file.fingerprints stayed empty and the hash was never an IOC,
// never enriched (VirusTotal), never swept (retro-hunt) and never scored
// (threat_intel confidence). Measured on a live SentinelOne tenant: alerts
// carried the sha256 in raw_event while iocs was [].

func fingerprintValues(t *testing.T, ocsf map[string]interface{}) []string {
	t.Helper()
	file, ok := ocsf["file"].(map[string]interface{})
	if !ok {
		return nil
	}
	var out []string
	switch fps := file["fingerprints"].(type) {
	case []map[string]interface{}:
		for _, fp := range fps {
			if v, ok := fp["value"].(string); ok {
				out = append(out, v)
			}
		}
	case []interface{}:
		for _, item := range fps {
			if fp, ok := item.(map[string]interface{}); ok {
				if v, ok := fp["value"].(string); ok {
					out = append(out, v)
				}
			}
		}
	}
	return out
}

func edrEnvelope(hashes map[string]interface{}) *RawEvent {
	payload := map[string]interface{}{
		"source":      "sentinelone",
		"external_id": "THREAT-1",
		"title":       "Malware",
		"severity":    "high",
		"hostname":    "ws-1",
		"raw_event":   map[string]interface{}{"id": "THREAT-1"},
	}
	for k, v := range hashes {
		payload[k] = v
	}
	return &RawEvent{
		ConnectorID:   "c1",
		ConnectorType: "sentinelone",
		TenantID:      "11111111-1111-1111-1111-111111111111",
		ReceivedAt:    "2026-12-03T00:00:00Z",
		Payload:       payload,
	}
}

func TestCanonicalEdrHashBecomesFileFingerprint(t *testing.T) {
	n := newTestNormalizer()
	const sha256 = "0aea060bbfcb0e556068a1f2a01281980fef7b9212e0ce091d919edaac8ead18"
	ev, err := n.Normalize(edrEnvelope(map[string]interface{}{
		"sha256": sha256,
		"sha1":   "17bdf57734adb6d4bc378788a13985dc45d34e52",
		"md5":    "d41d8cd98f00b204e9800998ecf8427e",
	}))
	if err != nil {
		t.Fatalf("Normalize error: %v", err)
	}
	vals := fingerprintValues(t, ev.OcsfEvent)
	if len(vals) == 0 {
		t.Fatalf("file.fingerprints is empty; the hash was dropped at ingest")
	}
	// The strongest hash leads, so the promoter's fingerprints[0].value — the
	// single value every downstream reader keys on — is the sha256.
	if vals[0] != sha256 {
		t.Errorf("fingerprints[0].value = %q, want the sha256 %q", vals[0], sha256)
	}
	if len(vals) != 3 {
		t.Errorf("got %d fingerprints, want 3 (sha256+sha1+md5): %v", len(vals), vals)
	}
}

func TestCanonicalEdrHashIsLowercased(t *testing.T) {
	n := newTestNormalizer()
	ev, err := n.Normalize(edrEnvelope(map[string]interface{}{
		"sha256": "0AEA060BBFCB0E556068A1F2A01281980FEF7B9212E0CE091D919EDAAC8EAD18",
	}))
	if err != nil {
		t.Fatalf("Normalize error: %v", err)
	}
	vals := fingerprintValues(t, ev.OcsfEvent)
	want := "0aea060bbfcb0e556068a1f2a01281980fef7b9212e0ce091d919edaac8ead18"
	if len(vals) != 1 || vals[0] != want {
		t.Errorf("fingerprints = %v, want the single lower-cased sha256 %q", vals, want)
	}
}

func TestCanonicalEdrNoHashNoFingerprints(t *testing.T) {
	n := newTestNormalizer()
	// A behavioural detection carries no file hash, and a placeholder like
	// "N/A" or an empty string must not become a bogus fingerprint.
	ev, err := n.Normalize(edrEnvelope(map[string]interface{}{
		"sha256": "N/A",
		"md5":    "",
	}))
	if err != nil {
		t.Fatalf("Normalize error: %v", err)
	}
	if vals := fingerprintValues(t, ev.OcsfEvent); len(vals) != 0 {
		t.Errorf("fingerprints = %v, want none for a hashless detection", vals)
	}
}

func TestCanonicalGenericFileHashBecomesFingerprint(t *testing.T) {
	n := newTestNormalizer()
	// A connector that emits the generic `file_hash` key: the hex length
	// identifies the algorithm (40 ⇒ SHA-1 here).
	const h = "17bdf57734adb6d4bc378788a13985dc45d34e52"
	ev, err := n.Normalize(edrEnvelope(map[string]interface{}{"file_hash": h}))
	if err != nil {
		t.Fatalf("Normalize error: %v", err)
	}
	vals := fingerprintValues(t, ev.OcsfEvent)
	if len(vals) != 1 || vals[0] != h {
		t.Errorf("fingerprints = %v, want the single file_hash %q", vals, h)
	}
}
