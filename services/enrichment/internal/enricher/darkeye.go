package enricher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	darkeyeSourceName         = "darkeye"
	darkeyeHIBRBaseURL        = "https://haveibeenransom.com"
	darkeyeBreachHouseBaseURL = "https://breach.house"

	darkeyeHIBRProduct        = "haveibeenransom"
	darkeyeBreachHouseProduct = "breach-house"

	// One page per HaveIBeenRansom dataset (20 listings) and 25 records per
	// Breach House section. Enough to say whether and how the domain is
	// exposed; a result cut short is tagged darkeye:partial.
	darkeyeHIBRMaxPages      = 1
	darkeyeBreachHouseLimit  = 25
	darkeyeMaxErrorMsgLength = 200
)

// Record categories, in the vocabulary DarkWebContext.Categories documents.
const (
	darkeyeCategoryRansomware = "ransomware-leak"
	darkeyeCategoryBreach     = "data-breach"
	darkeyeCategoryLeads      = "lead-list"
	darkeyeCategoryStealer    = "stealer-log"
)

var darkeyeHIBRDatasets = []struct{ dataset, category string }{
	{"ransomware", darkeyeCategoryRansomware},
	{"breach", darkeyeCategoryBreach},
}

var darkeyeBreachHouseSections = []struct{ section, category string }{
	{"ransomware", darkeyeCategoryRansomware},
	{"breaches", darkeyeCategoryBreach},
	{"leads", darkeyeCategoryLeads},
	{"stealers", darkeyeCategoryStealer},
}

// DarkEyeClient reports whether a domain appears on ransomware leak sites or
// in breach, lead-list and stealer-log data, from the two DarkEye products
// with a public API: HaveIBeenRansom and Breach House. Each product has its
// own optional key and a product without one is skipped.
//
// The answer is about the organisation that owns the domain having been hit,
// not about the domain being hostile, so like IPInfo it contributes no
// RiskScore: a victim's domain must not read as malicious in triage. Product
// and category travel in the darkeye:<product>:<category> tags, and the
// ransomware groups behind the leak-site listings in Classification.
//
// If one product fails, the other's records are kept and the failure is
// reported in EnrichmentErrors. Only when every configured product fails is
// the call an error.
type DarkEyeClient struct {
	hibrKey            string
	breachHouseKey     string
	hibrBaseURL        string
	breachHouseBaseURL string
	httpClient         *http.Client
}

// NewDarkEyeClient creates a DarkEye client. With neither key set every call
// is a no-op (returns nil, nil), as for every provider here.
func NewDarkEyeClient(hibrKey, breachHouseKey string) *DarkEyeClient {
	return &DarkEyeClient{
		hibrKey:            hibrKey,
		breachHouseKey:     breachHouseKey,
		hibrBaseURL:        darkeyeHIBRBaseURL,
		breachHouseBaseURL: darkeyeBreachHouseBaseURL,
		httpClient:         defaultHTTPClient(),
	}
}

func (c *DarkEyeClient) configured() bool {
	return c != nil && (c.hibrKey != "" || c.breachHouseKey != "")
}

type darkeyeRecord struct {
	product    string
	category   string
	group      string
	discovered string
}

type darkeyeProductResult struct {
	product   string
	records   []darkeyeRecord
	truncated bool
	err       error
}

// EnrichDomain looks the domain up in every configured DarkEye product.
func (c *DarkEyeClient) EnrichDomain(ctx context.Context, domain string) (*EnrichmentResult, error) {
	if !c.configured() {
		return nil, nil
	}
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" {
		return nil, nil
	}

	type search struct {
		product string
		key     string
		run     func() ([]darkeyeRecord, bool, error)
	}
	searches := []search{
		{darkeyeHIBRProduct, c.hibrKey, func() ([]darkeyeRecord, bool, error) { return c.searchHIBR(ctx, domain) }},
		{darkeyeBreachHouseProduct, c.breachHouseKey, func() ([]darkeyeRecord, bool, error) { return c.searchBreachHouse(ctx, domain) }},
	}

	results := make([]darkeyeProductResult, len(searches))
	var wg sync.WaitGroup
	for i, s := range searches {
		results[i].product = s.product
		if s.key == "" {
			continue
		}
		wg.Add(1)
		go func(i int, s search) {
			defer wg.Done()
			results[i].records, results[i].truncated, results[i].err = s.run()
		}(i, s)
	}
	wg.Wait()

	var (
		records   []darkeyeRecord
		failures  []string
		answered  int
		truncated bool
	)
	for i, s := range searches {
		if s.key == "" {
			continue
		}
		r := results[i]
		if r.err != nil {
			failures = append(failures, fmt.Sprintf("darkeye %s: %v", r.product, r.err))
			continue
		}
		answered++
		records = append(records, r.records...)
		truncated = truncated || r.truncated
	}

	if answered == 0 {
		return nil, errors.New(strings.Join(failures, "; "))
	}
	if len(records) == 0 && len(failures) == 0 {
		return nil, nil
	}
	return darkeyeResult(domain, records, truncated, failures), nil
}

func darkeyeResult(domain string, records []darkeyeRecord, truncated bool, failures []string) *EnrichmentResult {
	result := &EnrichmentResult{
		IOCType:          IOCTypeDomain,
		Value:            domain,
		Sources:          []EnrichmentSource{{Name: darkeyeSourceName, Tier: "commercial", Timestamp: time.Now()}},
		EnrichmentErrors: failures,
		EnrichedAt:       time.Now(),
	}
	if len(records) == 0 {
		return result
	}

	dw := &DarkWebContext{Mentions: len(records)}
	seenTag := map[string]bool{}
	seenCategory := map[string]bool{}
	seenGroup := map[string]bool{}
	for _, r := range records {
		tag := "darkeye:" + r.product + ":" + r.category
		if !seenTag[tag] {
			seenTag[tag] = true
			result.Tags = append(result.Tags, tag)
		}
		if !seenCategory[r.category] {
			seenCategory[r.category] = true
			dw.Categories = append(dw.Categories, r.category)
		}
		if r.category == darkeyeCategoryRansomware && r.group != "" && !seenGroup[r.group] {
			seenGroup[r.group] = true
			dw.Sources = append(dw.Sources, r.group)
			result.Classification.ThreatActors = append(result.Classification.ThreatActors, r.group)
		}
		if t, ok := parseDarkEyeTime(r.discovered); ok {
			if dw.FirstSeen == nil || t.Before(*dw.FirstSeen) {
				first := t
				dw.FirstSeen = &first
			}
			if dw.LastSeen == nil || t.After(*dw.LastSeen) {
				last := t
				dw.LastSeen = &last
			}
		}
	}
	if truncated {
		result.Tags = append(result.Tags, "darkeye:partial")
	}
	result.DarkWeb = dw
	result.FirstSeen = dw.FirstSeen
	result.LastSeen = dw.LastSeen
	return result
}

// searchHIBR reads the HaveIBeenRansom metadata endpoint for each dataset.
func (c *DarkEyeClient) searchHIBR(ctx context.Context, domain string) ([]darkeyeRecord, bool, error) {
	var (
		records   []darkeyeRecord
		truncated bool
	)
	for _, d := range darkeyeHIBRDatasets {
		seen := map[string]bool{}
		hasNext := false
		for page := 1; page <= darkeyeHIBRMaxPages; page++ {
			endpoint := fmt.Sprintf("%s/api/metadata/domain/%s/%d?dataset=%s",
				c.hibrBaseURL, url.PathEscape(domain), page, url.QueryEscape(d.dataset))
			body, err := c.get(ctx, endpoint, c.hibrKey)
			if err != nil {
				return nil, false, err
			}
			items, next, err := parseHIBRPage(body)
			if err != nil {
				return nil, false, err
			}
			for _, item := range items {
				id := rawID(item, "id", "victim_id")
				if id != "" {
					if seen[id] {
						continue
					}
					seen[id] = true
				}
				records = append(records, darkeyeRecord{
					product:    darkeyeHIBRProduct,
					category:   d.category,
					group:      rawString(item, "group_name"),
					discovered: rawString(item, "discovered"),
				})
			}
			hasNext = next
			if !next {
				break
			}
		}
		truncated = truncated || hasNext
	}
	return records, truncated, nil
}

// parseHIBRPage validates one HaveIBeenRansom page before reading it, so a
// response of the wrong shape becomes this product's error rather than a
// panic or a silently empty answer.
func parseHIBRPage(body []byte) ([]map[string]json.RawMessage, bool, error) {
	var page map[string]json.RawMessage
	if err := json.Unmarshal(body, &page); err != nil || page == nil {
		return nil, false, errors.New("unexpected response: not a JSON object")
	}
	if raw, ok := page["success"]; ok {
		var success bool
		if json.Unmarshal(raw, &success) == nil && !success {
			msg := rawString(page, "message")
			if msg == "" {
				msg = "the API reported an error"
			}
			return nil, false, errors.New(truncateMsg(msg))
		}
	}
	items, err := rawObjects(page["results"])
	if err != nil {
		return nil, false, fmt.Errorf("unexpected response: results %w", err)
	}

	hasNext := false
	if raw, ok := page["pagination"]; ok && !isJSONNull(raw) {
		var pagination map[string]json.RawMessage
		if err := json.Unmarshal(raw, &pagination); err != nil || pagination == nil {
			return nil, false, errors.New("unexpected response: pagination is not an object")
		}
		if rawNext, ok := pagination["has_next"]; ok && !isJSONNull(rawNext) {
			if err := json.Unmarshal(rawNext, &hasNext); err != nil {
				return nil, false, errors.New("unexpected response: pagination.has_next is not a boolean")
			}
		}
	}
	return items, hasNext, nil
}

// searchBreachHouse runs one Breach House search, which answers with a
// ransomware, breaches, leads and stealers section.
func (c *DarkEyeClient) searchBreachHouse(ctx context.Context, domain string) ([]darkeyeRecord, bool, error) {
	endpoint := fmt.Sprintf("%s/api/v1/search?q=%s&limit=%d",
		c.breachHouseBaseURL, url.QueryEscape(domain), darkeyeBreachHouseLimit)
	body, err := c.get(ctx, endpoint, c.breachHouseKey)
	if err != nil {
		return nil, false, err
	}

	var page map[string]json.RawMessage
	if err := json.Unmarshal(body, &page); err != nil || page == nil {
		return nil, false, errors.New("unexpected response: not a JSON object")
	}
	var (
		records   []darkeyeRecord
		truncated bool
	)
	for _, s := range darkeyeBreachHouseSections {
		var section map[string]json.RawMessage
		if err := json.Unmarshal(page[s.section], &section); err != nil || section == nil {
			return nil, false, fmt.Errorf("unexpected response: %s section is not an object", s.section)
		}
		items, err := rawObjects(section["results"])
		if err != nil {
			return nil, false, fmt.Errorf("unexpected response: %s.results %w", s.section, err)
		}
		var total int
		if err := json.Unmarshal(section["total"], &total); err != nil {
			return nil, false, fmt.Errorf("unexpected response: %s.total is not an integer", s.section)
		}
		truncated = truncated || total > len(items)
		for _, item := range items {
			records = append(records, darkeyeRecord{
				product:    darkeyeBreachHouseProduct,
				category:   s.category,
				group:      rawString(item, "group_name"),
				discovered: rawString(item, "discovered"),
			})
		}
	}
	return records, truncated, nil
}

// get sends one authenticated GET. The key travels in the Authorization
// header, never the URL, and a failed answer's body is not echoed into the
// error, so neither the key nor returned data reaches the logs.
func (c *DarkEyeClient) get(ctx context.Context, endpoint, key string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+key)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read error: %w", err)
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, fmt.Errorf("HTTP %d: the API key was rejected", resp.StatusCode)
	case resp.StatusCode == http.StatusTooManyRequests:
		return nil, errors.New("HTTP 429: rate limit reached")
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return body, nil
}

// rawObjects decodes a JSON array and keeps its object elements. A missing
// value, null or anything other than an array is an error.
func rawObjects(raw json.RawMessage) ([]map[string]json.RawMessage, error) {
	var elems []json.RawMessage
	if err := json.Unmarshal(raw, &elems); err != nil || elems == nil {
		return nil, errors.New("is not a list")
	}
	items := make([]map[string]json.RawMessage, 0, len(elems))
	for _, e := range elems {
		var item map[string]json.RawMessage
		if json.Unmarshal(e, &item) == nil && item != nil {
			items = append(items, item)
		}
	}
	return items, nil
}

// rawString returns the field as a string, or "" when it is absent or not a
// string.
func rawString(m map[string]json.RawMessage, key string) string {
	var s string
	if raw, ok := m[key]; ok && json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	return ""
}

// rawID returns the first of the keys holding a string or a number.
func rawID(m map[string]json.RawMessage, keys ...string) string {
	for _, key := range keys {
		raw, ok := m[key]
		if !ok || isJSONNull(raw) {
			continue
		}
		if s := rawString(m, key); s != "" {
			return s
		}
		var n json.Number
		if json.Unmarshal(raw, &n) == nil {
			return n.String()
		}
	}
	return ""
}

func isJSONNull(raw json.RawMessage) bool {
	return strings.TrimSpace(string(raw)) == "null"
}

func truncateMsg(s string) string {
	if len(s) > darkeyeMaxErrorMsgLength {
		return s[:darkeyeMaxErrorMsgLength]
	}
	return s
}

// parseDarkEyeTime reads the discovery dates the products return, such as
// "2024-12-16 21:07:57.040833", as UTC.
func parseDarkEyeTime(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999", "2006-01-02T15:04:05.999999999", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}
