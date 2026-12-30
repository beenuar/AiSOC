package server

import (
	"reflect"
	"testing"
)

// The install's own address (AISOC_PUBLIC_URL) is the allow-list when no
// explicit one is configured, so a cloud or Kubernetes install names its
// address once instead of once per service.
func TestCORSOriginsComeFromTheInstallAddress(t *testing.T) {
	t.Setenv("AISOC_CORS_ORIGINS", "")
	t.Setenv("CORS_ORIGINS", "")
	t.Setenv("AISOC_PUBLIC_URL", "https://10.20.0.5/, https://aisoc.corp.internal")

	got := resolveCORSOrigins()
	want := []string{"https://10.20.0.5", "https://aisoc.corp.internal"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("resolveCORSOrigins() = %v, want %v", got, want)
	}
}

func TestAnExplicitAllowListWinsOverTheInstallAddress(t *testing.T) {
	t.Setenv("AISOC_PUBLIC_URL", "https://10.20.0.5")
	t.Setenv("AISOC_CORS_ORIGINS", "https://tools.corp.internal")

	got := resolveCORSOrigins()
	if !reflect.DeepEqual(got, []string{"https://tools.corp.internal"}) {
		t.Fatalf("resolveCORSOrigins() = %v", got)
	}
}
