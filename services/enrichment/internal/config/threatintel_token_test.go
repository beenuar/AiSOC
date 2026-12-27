package config

import "testing"

// cfg.ServiceToken is read only by the threatintel feed-lookup client
// (main.go -> enricher.NewThreatIntelClient). services/threatintel verifies
// AISOC_THREATINTEL_SERVICE_TOKEN first, then AISOC_SERVICE_TOKEN
// (tenant_scope.resolve_service_token, SERVICE_NAME="THREATINTEL"), and every
// install generates the two independently, so presenting only the shared
// token is a 401 on every lookup.
func TestThreatIntelClientTokenPrefersThePerServiceOverride(t *testing.T) {
	t.Setenv("AISOC_SERVICE_TOKEN", "shared")
	t.Setenv("AISOC_THREATINTEL_SERVICE_TOKEN", "threatintel-only")
	if got := Load().ServiceToken; got != "threatintel-only" {
		t.Errorf("ServiceToken = %q, want the AISOC_THREATINTEL_SERVICE_TOKEN value", got)
	}
}

func TestThreatIntelClientTokenFallsBackToTheSharedToken(t *testing.T) {
	t.Setenv("AISOC_SERVICE_TOKEN", "shared")
	t.Setenv("AISOC_THREATINTEL_SERVICE_TOKEN", "")
	if got := Load().ServiceToken; got != "shared" {
		t.Errorf("ServiceToken = %q, want the shared fallback", got)
	}
}

// resolve_service_token and tenantauth.ResolveServiceToken both trim, so a
// blank override is unset and a trailing newline (a file-sourced secret) is
// not part of the token.
func TestThreatIntelClientTokenIsTrimmed(t *testing.T) {
	for _, c := range []struct{ shared, specific, want string }{
		{"shared", "  \n", "shared"},
		{"shared", " threatintel-only\n", "threatintel-only"},
		{"shared\n", "", "shared"},
		{" ", "", ""},
	} {
		t.Setenv("AISOC_SERVICE_TOKEN", c.shared)
		t.Setenv("AISOC_THREATINTEL_SERVICE_TOKEN", c.specific)
		if got := Load().ServiceToken; got != c.want {
			t.Errorf("shared=%q specific=%q: ServiceToken = %q, want %q", c.shared, c.specific, got, c.want)
		}
	}
}
