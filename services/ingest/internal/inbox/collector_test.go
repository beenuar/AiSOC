package inbox

import (
	"testing"

	"github.com/google/uuid"
)

func TestTheCollectorIsTheTokensLabelNotAnythingOnTheWire(t *testing.T) {
	tok := &Token{TenantID: uuid.New(), TemplateID: "generic-json", Label: "site-a fluent-bit"}
	ocsf := map[string]any{
		"metadata": map[string]any{"version": "1.1.0", "collector": map[string]any{"name": "set by the sender"}},
	}
	StampCollector(ocsf, "inbox", tok, "generic-json")

	metadata := ocsf["metadata"].(map[string]any)
	if metadata["version"] != "1.1.0" {
		t.Errorf("stamping the collector must keep the rest of metadata, got %v", metadata)
	}
	collector := metadata["collector"].(map[string]any)
	if collector["name"] != "site-a fluent-bit" || collector["kind"] != "inbox" || collector["template"] != "generic-json" {
		t.Errorf("collector = %v", collector)
	}
}

func TestAnUnlabelledTokenStillNamesTheRoute(t *testing.T) {
	ocsf := map[string]any{}
	StampCollector(ocsf, "syslog", &Token{TemplateID: "syslog"}, "syslog")
	collector := ocsf["metadata"].(map[string]any)["collector"].(map[string]any)
	if _, named := collector["name"]; named {
		t.Errorf("an empty label must not become an empty name: %v", collector)
	}
	if collector["kind"] != "syslog" {
		t.Errorf("collector = %v", collector)
	}
}
