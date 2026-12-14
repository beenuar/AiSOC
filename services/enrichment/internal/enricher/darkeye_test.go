package enricher

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	hibrRansomwarePage = `{"results": [
      {"id": 101, "post_title": "example.com", "website": "example.com", "group_name": "qilin",
       "country": "US", "discovered": "2024-12-16 21:07:57.040833", "post_url": null},
      {"id": 101, "post_title": "example.com", "group_name": "qilin"}
    ], "pagination": {"current_page": 1, "total_pages": 1, "has_next": false}}`
	hibrBreachPage = `{"results": [
      {"id": "b1", "post_title": "Example customer export", "discovered": "2025-03-02 08:00:00"}
    ], "pagination": {"current_page": 1, "total_pages": 1, "has_next": false}}`
	breachHouseBody = `{
      "ransomware": {"total": 1, "results": [{"id": 42, "post_title": "Example", "group_name": "play"}]},
      "breaches": {"total": 0, "results": []},
      "leads": {"total": 0, "results": []},
      "stealers": {"total": 1, "results": [{"id": "st-1", "website": "example.com"}]}
    }`
)

// hibrServer answers HaveIBeenRansom metadata requests with the body for the
// requested dataset.
func hibrServer(t *testing.T, status int, pages map[string]string) (*httptest.Server, *int32) {
	t.Helper()
	var calls int32
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		if got := r.Header.Get("Authorization"); got != "Bearer hibr-key" {
			t.Errorf("expected Authorization=Bearer hibr-key, got %q", got)
		}
		if r.URL.Path != "/api/metadata/domain/example.com/1" {
			t.Errorf("unexpected path %q", r.URL.Path)
		}
		dataset := r.URL.Query().Get("dataset")
		if strings.Contains(r.URL.RawQuery, "key") {
			t.Errorf("the key must not travel in the URL, got query %q", r.URL.RawQuery)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(pages[dataset]))
	})), &calls
}

func breachHouseServer(t *testing.T, status int, body string) (*httptest.Server, *int32) {
	t.Helper()
	var calls int32
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		if got := r.Header.Get("Authorization"); got != "Bearer bh-key" {
			t.Errorf("expected Authorization=Bearer bh-key, got %q", got)
		}
		if r.URL.Path != "/api/v1/search" || r.URL.Query().Get("q") != "example.com" || r.URL.Query().Get("limit") != "25" {
			t.Errorf("unexpected request %s?%s", r.URL.Path, r.URL.RawQuery)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})), &calls
}

func newTestDarkEye(hibrKey, bhKey string, hibr, bh *httptest.Server) *DarkEyeClient {
	c := NewDarkEyeClient(hibrKey, bhKey)
	if hibr != nil {
		c.hibrBaseURL = hibr.URL
	}
	if bh != nil {
		c.breachHouseBaseURL = bh.URL
	}
	return c
}

func hasTag(tags []string, want string) bool {
	for _, tag := range tags {
		if tag == want {
			return true
		}
	}
	return false
}

func TestDarkEyeEnrichDomain_MergesBothProducts(t *testing.T) {
	hibr, _ := hibrServer(t, http.StatusOK, map[string]string{"ransomware": hibrRansomwarePage, "breach": hibrBreachPage})
	defer hibr.Close()
	bh, _ := breachHouseServer(t, http.StatusOK, breachHouseBody)
	defer bh.Close()

	res, err := newTestDarkEye("hibr-key", "bh-key", hibr, bh).EnrichDomain(context.Background(), " Example.COM. ")
	if err != nil || res == nil {
		t.Fatalf("unexpected result: res=%v err=%v", res, err)
	}
	if res.Value != "example.com" || res.IOCType != IOCTypeDomain {
		t.Errorf("domain not normalised: %q %q", res.IOCType, res.Value)
	}
	for _, want := range []string{
		"darkeye:haveibeenransom:ransomware-leak",
		"darkeye:haveibeenransom:data-breach",
		"darkeye:breach-house:ransomware-leak",
		"darkeye:breach-house:stealer-log",
	} {
		if !hasTag(res.Tags, want) {
			t.Errorf("missing tag %q in %v", want, res.Tags)
		}
	}
	if hasTag(res.Tags, "darkeye:partial") {
		t.Errorf("nothing was cut short, got %v", res.Tags)
	}
	if res.RiskScore != 0 {
		t.Errorf("a victim's domain must not read as malicious, got risk %v", res.RiskScore)
	}
	dw := res.DarkWeb
	if dw == nil || dw.Mentions != 4 {
		t.Fatalf("expected 4 records (the repeated HIBR id counted once), got %+v", dw)
	}
	if len(dw.Categories) != 3 {
		t.Errorf("expected ransomware-leak, data-breach and stealer-log, got %v", dw.Categories)
	}
	if got := res.Classification.ThreatActors; len(got) != 2 || got[0] != "qilin" || got[1] != "play" {
		t.Errorf("expected the ransomware groups qilin and play, got %v", got)
	}
	if dw.FirstSeen == nil || dw.FirstSeen.Format("2006-01-02") != "2024-12-16" ||
		dw.LastSeen == nil || dw.LastSeen.Format("2006-01-02") != "2025-03-02" {
		t.Errorf("discovery dates not mapped: first=%v last=%v", dw.FirstSeen, dw.LastSeen)
	}
	if len(res.Sources) != 1 || res.Sources[0].Name != "darkeye" || res.Sources[0].Tier != "commercial" {
		t.Errorf("source not named: %+v", res.Sources)
	}
	if len(res.EnrichmentErrors) != 0 {
		t.Errorf("no product failed, got %v", res.EnrichmentErrors)
	}
}

func TestDarkEyeEnrichDomain_MalformedHIBRKeepsBreachHouse(t *testing.T) {
	// A truthy value of the wrong type is the case that matters: a missing or
	// null pagination is a last page, a list or a string is a broken answer.
	cases := map[string]string{
		"pagination is a list":      `{"results": [], "pagination": ["bad"]}`,
		"pagination is a string":    `{"results": [], "pagination": "bad"}`,
		"has_next is not a boolean": `{"results": [], "pagination": {"has_next": "yes"}}`,
		"results is not a list":     `{"results": {"id": 1}, "pagination": null}`,
		"results is missing":        `{"pagination": {"has_next": false}}`,
		"body is a list":            `[]`,
		"body is not JSON":          `<html>`,
		"API reports failure":       `{"success": false, "message": "quota exceeded"}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			hibr, _ := hibrServer(t, http.StatusOK, map[string]string{"ransomware": body, "breach": body})
			defer hibr.Close()
			bh, _ := breachHouseServer(t, http.StatusOK, breachHouseBody)
			defer bh.Close()

			res, err := newTestDarkEye("hibr-key", "bh-key", hibr, bh).EnrichDomain(context.Background(), "example.com")
			if err != nil || res == nil {
				t.Fatalf("Breach House answered, so the call must succeed: res=%v err=%v", res, err)
			}
			if !hasTag(res.Tags, "darkeye:breach-house:stealer-log") || res.DarkWeb == nil || res.DarkWeb.Mentions != 2 {
				t.Errorf("Breach House records lost: tags=%v dark_web=%+v", res.Tags, res.DarkWeb)
			}
			for _, tag := range res.Tags {
				if strings.HasPrefix(tag, "darkeye:haveibeenransom:") {
					t.Errorf("no HaveIBeenRansom record should survive a broken answer, got %q", tag)
				}
			}
			if len(res.EnrichmentErrors) != 1 || !strings.HasPrefix(res.EnrichmentErrors[0], "darkeye haveibeenransom:") {
				t.Errorf("the HaveIBeenRansom failure must be reported, got %v", res.EnrichmentErrors)
			}
		})
	}
}

func TestDarkEyeEnrichDomain_MalformedBreachHouseKeepsHIBR(t *testing.T) {
	cases := map[string]string{
		"section is a list":     `{"ransomware": [], "breaches": {"total": 0, "results": []}, "leads": {"total": 0, "results": []}, "stealers": {"total": 0, "results": []}}`,
		"section is missing":    `{"breaches": {"total": 0, "results": []}, "leads": {"total": 0, "results": []}, "stealers": {"total": 0, "results": []}}`,
		"total is not a number": `{"ransomware": {"total": "1", "results": []}, "breaches": {"total": 0, "results": []}, "leads": {"total": 0, "results": []}, "stealers": {"total": 0, "results": []}}`,
		"results is not a list": `{"ransomware": {"total": 0, "results": "none"}, "breaches": {"total": 0, "results": []}, "leads": {"total": 0, "results": []}, "stealers": {"total": 0, "results": []}}`,
		"body is not an object": `"ok"`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			hibr, _ := hibrServer(t, http.StatusOK, map[string]string{"ransomware": hibrRansomwarePage, "breach": hibrBreachPage})
			defer hibr.Close()
			bh, _ := breachHouseServer(t, http.StatusOK, body)
			defer bh.Close()

			res, err := newTestDarkEye("hibr-key", "bh-key", hibr, bh).EnrichDomain(context.Background(), "example.com")
			if err != nil || res == nil {
				t.Fatalf("HaveIBeenRansom answered, so the call must succeed: res=%v err=%v", res, err)
			}
			if !hasTag(res.Tags, "darkeye:haveibeenransom:ransomware-leak") || res.DarkWeb == nil || res.DarkWeb.Mentions != 2 {
				t.Errorf("HaveIBeenRansom records lost: tags=%v dark_web=%+v", res.Tags, res.DarkWeb)
			}
			if len(res.EnrichmentErrors) != 1 || !strings.HasPrefix(res.EnrichmentErrors[0], "darkeye breach-house:") {
				t.Errorf("the Breach House failure must be reported, got %v", res.EnrichmentErrors)
			}
		})
	}
}

func TestDarkEyeEnrichDomain_EveryProductFailingIsAnError(t *testing.T) {
	hibr, _ := hibrServer(t, http.StatusUnauthorized, map[string]string{"ransomware": `{"detail": "secret-echo"}`})
	defer hibr.Close()
	bh, _ := breachHouseServer(t, http.StatusTooManyRequests, `{"detail": "secret-echo"}`)
	defer bh.Close()

	res, err := newTestDarkEye("hibr-key", "bh-key", hibr, bh).EnrichDomain(context.Background(), "example.com")
	if err == nil || res != nil {
		t.Fatalf("expected an error, got res=%v err=%v", res, err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "haveibeenransom: HTTP 401") || !strings.Contains(msg, "breach-house: HTTP 429") {
		t.Errorf("both failures must be named, got %q", msg)
	}
	if strings.Contains(msg, "secret-echo") || strings.Contains(msg, "hibr-key") || strings.Contains(msg, "bh-key") {
		t.Errorf("the error must not echo the body or the key, got %q", msg)
	}
}

func TestDarkEyeEnrichDomain_OnlyConfiguredProductsAreCalled(t *testing.T) {
	hibr, hibrCalls := hibrServer(t, http.StatusOK, map[string]string{"ransomware": hibrRansomwarePage, "breach": hibrBreachPage})
	defer hibr.Close()
	bh, bhCalls := breachHouseServer(t, http.StatusOK, breachHouseBody)
	defer bh.Close()

	res, err := newTestDarkEye("hibr-key", "", hibr, bh).EnrichDomain(context.Background(), "example.com")
	if err != nil || res == nil {
		t.Fatalf("unexpected result: res=%v err=%v", res, err)
	}
	if atomic.LoadInt32(bhCalls) != 0 {
		t.Error("Breach House has no key and must not be called")
	}
	if atomic.LoadInt32(hibrCalls) != 2 {
		t.Errorf("expected one request per HaveIBeenRansom dataset, got %d", atomic.LoadInt32(hibrCalls))
	}
	for _, tag := range res.Tags {
		if strings.HasPrefix(tag, "darkeye:breach-house:") {
			t.Errorf("unexpected Breach House tag %q", tag)
		}
	}
}

func TestDarkEyeEnrichDomain_TruncatedAnswerIsTagged(t *testing.T) {
	more := `{"results": [{"id": 1, "group_name": "akira"}], "pagination": {"has_next": true}}`
	hibr, _ := hibrServer(t, http.StatusOK, map[string]string{"ransomware": more, "breach": hibrBreachPage})
	defer hibr.Close()

	res, err := newTestDarkEye("hibr-key", "", hibr, nil).EnrichDomain(context.Background(), "example.com")
	if err != nil || res == nil {
		t.Fatalf("unexpected result: res=%v err=%v", res, err)
	}
	if !hasTag(res.Tags, "darkeye:partial") {
		t.Errorf("a result cut short must say so, got %v", res.Tags)
	}

	bhMore := strings.Replace(breachHouseBody, `"stealers": {"total": 1`, `"stealers": {"total": 40`, 1)
	bh, _ := breachHouseServer(t, http.StatusOK, bhMore)
	defer bh.Close()
	res, err = newTestDarkEye("", "bh-key", nil, bh).EnrichDomain(context.Background(), "example.com")
	if err != nil || res == nil || !hasTag(res.Tags, "darkeye:partial") {
		t.Errorf("a Breach House total above the returned records must say so: res=%v err=%v", res, err)
	}
}

func TestDarkEyeEnrichDomain_NoRecordsIsNoResult(t *testing.T) {
	empty := `{"results": [], "pagination": {"has_next": false}}`
	hibr, _ := hibrServer(t, http.StatusOK, map[string]string{"ransomware": empty, "breach": empty})
	defer hibr.Close()

	res, err := newTestDarkEye("hibr-key", "", hibr, nil).EnrichDomain(context.Background(), "example.com")
	if err != nil || res != nil {
		t.Errorf("a clean domain returns nothing, got res=%v err=%v", res, err)
	}
}

func TestDarkEyeEnrichDomain_EmptyKeysIsNoOp(t *testing.T) {
	res, err := NewDarkEyeClient("", "").EnrichDomain(context.Background(), "example.com")
	if err != nil || res != nil {
		t.Errorf("empty keys must no-op, got res=%v err=%v", res, err)
	}
}

func TestDarkEyeReachesTheMergedDomainResult(t *testing.T) {
	// Through the orchestrator rather than the client alone: a provider that
	// is not in the domain fan-out would pass every test above.
	hibr, _ := hibrServer(t, http.StatusOK, map[string]string{"ransomware": hibrRansomwarePage, "breach": hibrBreachPage})
	defer hibr.Close()
	bh, _ := breachHouseServer(t, http.StatusOK, `{"ransomware": []}`)
	defer bh.Close()

	e := New(Config{DarkEyeHIBRAPIKey: "hibr-key", DarkEyeBreachHouseKey: "bh-key"})
	e.darkeyeClient.hibrBaseURL = hibr.URL
	e.darkeyeClient.breachHouseBaseURL = bh.URL

	res, err := e.Enrich(context.Background(), EnrichRequest{IOCType: IOCTypeDomain, Value: "example.com"})
	if err != nil || res == nil {
		t.Fatalf("unexpected result: res=%v err=%v", res, err)
	}
	if !hasTag(res.Tags, "darkeye:haveibeenransom:ransomware-leak") || res.DarkWeb == nil {
		t.Errorf("DarkEye records did not reach the merged result: tags=%v dark_web=%+v", res.Tags, res.DarkWeb)
	}
	if len(res.EnrichmentErrors) != 1 || !strings.HasPrefix(res.EnrichmentErrors[0], "darkeye breach-house:") {
		t.Errorf("the Breach House failure must reach the merged result, got %v", res.EnrichmentErrors)
	}
}
