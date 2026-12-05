package enricher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const ip2locationBaseURL = "https://api.ip2location.io"

// IP2LocationClient resolves an IP to geolocation and network context via
// ip2location.io. The free plan returns geo + ASN; Starter adds the ISP name;
// Plus and Security add proxy context (VPN / Tor / data-center / residential
// proxy), which is surfaced when present. IP2Location.io provides context,
// never a maliciousness verdict, so it contributes no RiskScore — the same
// contract as the IPInfo client beside it.
//
// The free and keyless tiers require attribution in any public product using
// the data; the enrichment README row carries that note next to the env var.
type IP2LocationClient struct {
	key        string
	baseURL    string
	httpClient *http.Client
}

// NewIP2LocationClient creates an ip2location.io client. An empty key makes
// every call a no-op (returns nil, nil).
func NewIP2LocationClient(key string) *IP2LocationClient {
	return &IP2LocationClient{
		key:     key,
		baseURL: ip2locationBaseURL,
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

type ip2locationResponse struct {
	IP          string  `json:"ip"`
	CountryCode string  `json:"country_code"`
	CountryName string  `json:"country_name"`
	RegionName  string  `json:"region_name"`
	CityName    string  `json:"city_name"`
	Latitude    float64 `json:"latitude"`
	Longitude   float64 `json:"longitude"`
	ASN         string  `json:"asn"` // numeric string, e.g. "15169"
	AS          string  `json:"as"`  // AS organisation name
	ISP         string  `json:"isp"` // Starter plan and above
	IsProxy     bool    `json:"is_proxy"`
	Proxy       *struct {
		ProxyType          string `json:"proxy_type"` // "VPN", "TOR", "DCH", "PUB", "WEB", "RES"
		IsVPN              bool   `json:"is_vpn"`
		IsTor              bool   `json:"is_tor"`
		IsDataCenter       bool   `json:"is_data_center"`
		IsPublicProxy      bool   `json:"is_public_proxy"`
		IsResidentialProxy bool   `json:"is_residential_proxy"`
	} `json:"proxy,omitempty"`
}

// EnrichIP resolves geolocation and network context for the given IP.
func (c *IP2LocationClient) EnrichIP(ctx context.Context, ip string) (*EnrichmentResult, error) {
	if c.key == "" {
		return nil, nil
	}

	// ip2location.io authenticates with a `key` query parameter only — no
	// header form is documented — which collides with this package's rule
	// that a credential never reaches a URL (a *url.Error stringifies the
	// URL it failed on, so a query-string key would reach the logs through
	// any wrapped transport error; see the IPInfo client's header choice).
	// With no header available, the rule is enforced at the error boundary
	// instead: every error path below scrubs the key before wrapping.
	endpoint := fmt.Sprintf("%s/?key=%s&ip=%s", c.baseURL, url.QueryEscape(c.key), url.QueryEscape(ip))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("IP2Location request build failed: %s", c.scrub(err))
	}
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		// The sibling clients' remedy, exactly (see shodan.go): a
		// *url.Error stringifies the URL it failed on, so rewrite the
		// error's own RawQuery before wrapping — no copy of the key
		// survives in the error or anything that later unwraps it, and
		// `%w` keeps the chain intact for errors.As callers. scrub()
		// stays as the fallback for non-url.Error shapes.
		var uerr *url.Error
		if errors.As(err, &uerr) {
			if u, perr := url.Parse(uerr.URL); perr == nil {
				u.RawQuery = "key=REDACTED"
				uerr.URL = u.String()
			}
			return nil, fmt.Errorf("IP2Location request failed: %w", err)
		}
		return nil, fmt.Errorf("IP2Location request failed: %s", c.scrub(err))
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("IP2Location read error: %s", c.scrub(err))
	}

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		// The body of an error response names the failure ("invalid API
		// key", quota exhausted) without echoing the key; still, cap what
		// can travel and scrub defensively.
		detail := strings.TrimSpace(string(body))
		if len(detail) > 200 {
			detail = detail[:200]
		}
		return nil, fmt.Errorf("IP2Location HTTP %d: %s", resp.StatusCode, c.scrubText(detail))
	}

	var ir ip2locationResponse
	if err := json.Unmarshal(body, &ir); err != nil {
		return nil, fmt.Errorf("IP2Location parse error: %s", c.scrub(err))
	}

	return c.toResult(ip, &ir), nil
}

// scrub returns err's text with the API key replaced, so a wrapped transport
// error (which stringifies the full request URL) cannot leak the credential.
func (c *IP2LocationClient) scrub(err error) string {
	if err == nil {
		return ""
	}
	return c.scrubText(err.Error())
}

func (c *IP2LocationClient) scrubText(s string) string {
	if c.key == "" {
		return s
	}
	s = strings.ReplaceAll(s, url.QueryEscape(c.key), "[redacted]")
	return strings.ReplaceAll(s, c.key, "[redacted]")
}

func (c *IP2LocationClient) toResult(ip string, ir *ip2locationResponse) *EnrichmentResult {
	geo := &GeoLocation{
		Country:     ir.CountryName,
		CountryCode: ir.CountryCode,
		City:        ir.CityName,
		Region:      ir.RegionName,
		Latitude:    ir.Latitude,
		Longitude:   ir.Longitude,
		ASOrg:       strings.TrimSpace(ir.AS),
		ISP:         strings.TrimSpace(ir.ISP),
	}
	if asn, err := strconv.ParseInt(strings.TrimPrefix(strings.TrimSpace(ir.ASN), "AS"), 10, 64); err == nil {
		geo.ASN = asn
	}

	result := &EnrichmentResult{
		IOCType: IOCTypeIP,
		Value:   ip,
		Sources: []EnrichmentSource{
			{Name: "ip2location", Tier: "free", Timestamp: time.Now(), Cached: false},
		},
		EnrichedAt: time.Now(),
	}
	if geoHasData(geo) {
		result.GeoLocation = geo
	}

	// Proxy context arrives on the Plus/Security plans; `is_proxy` alone is
	// present on lower tiers. Flags and tags mirror the IPInfo privacy
	// mapping so the merged result speaks one vocabulary regardless of
	// which provider answered.
	if ir.IsProxy {
		result.Tags = append(result.Tags, "proxy")
	}
	if p := ir.Proxy; p != nil {
		result.IsVPN = p.IsVPN
		result.IsTOR = p.IsTor
		result.IsDatacenter = p.IsDataCenter
		if p.IsVPN {
			result.Tags = append(result.Tags, "vpn")
		}
		if p.IsTor {
			result.Tags = append(result.Tags, "tor")
		}
		if p.IsDataCenter {
			result.Tags = append(result.Tags, "hosting")
		}
		if p.IsResidentialProxy {
			result.Tags = append(result.Tags, "residential-proxy")
		}
	}

	return result
}
