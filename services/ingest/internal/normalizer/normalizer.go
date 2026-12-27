// Package normalizer converts raw connector events to OCSF format
package normalizer

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/beenuar/aisoc/services/ingest/internal/activity"
	"github.com/beenuar/aisoc/services/ingest/internal/attck"
	"github.com/beenuar/aisoc/services/ingest/internal/config"
	"github.com/beenuar/aisoc/services/ingest/internal/enrichment"
	"github.com/beenuar/aisoc/services/ingest/internal/eventcatalog"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
)

// OcsfBaseEvent is a minimal representation of an OCSF event for internal processing
type OcsfBaseEvent struct {
	ClassUID     int                    `json:"class_uid"`
	ClassName    string                 `json:"class_name"`
	CategoryUID  int                    `json:"category_uid"`
	CategoryName string                 `json:"category_name"`
	ActivityID   int                    `json:"activity_id"`
	TypeUID      int                    `json:"type_uid"`
	Time         string                 `json:"time"`
	SeverityID   int                    `json:"severity_id"`
	Severity     string                 `json:"severity"`
	Metadata     OcsfMetadata           `json:"metadata"`
	TenantUID    string                 `json:"tenant_uid"`
	ConnectorID  string                 `json:"source_connector_id"`
	IngestTime   string                 `json:"ingest_time"`
	EventID      string                 `json:"event_id"`
	RawData      string                 `json:"raw_data,omitempty"`
	Extra        map[string]interface{} `json:"-"`
}

// OcsfMetadata contains event metadata
type OcsfMetadata struct {
	Version    string      `json:"version"`
	Product    OcsfProduct `json:"product"`
	TenantUID  string      `json:"tenant_uid,omitempty"`
	IngestedAt string      `json:"ingested_time"`
	OriginalAt string      `json:"original_time,omitempty"`
}

// OcsfProduct identifies the source product
type OcsfProduct struct {
	Name       string `json:"name"`
	VendorName string `json:"vendor_name"`
	Version    string `json:"version,omitempty"`
}

// RawEvent is the input from a connector
type RawEvent struct {
	ConnectorID   string                 `json:"connector_id"`
	ConnectorType string                 `json:"connector_type"`
	TenantID      string                 `json:"tenant_id"`
	ReceivedAt    string                 `json:"received_at"`
	Payload       map[string]interface{} `json:"payload"`
	SourceFormat  string                 `json:"source_format"`
}

// NormalizedEvent is the output ready for Kafka
type NormalizedEvent struct {
	ID                    string                 `json:"id"`
	ConnectorID           string                 `json:"connector_id"`
	TenantID              string                 `json:"tenant_id"`
	OcsfEvent             map[string]interface{} `json:"ocsf_event"`
	NormalizationVersion  string                 `json:"normalization_version"`
	NormalizationWarnings []string               `json:"normalization_warnings,omitempty"`
}

// Normalizer converts raw events to OCSF
type Normalizer struct {
	cfg        *config.Config
	version    string
	shodan     *enrichment.ShodanEnricher
	vulnCorrel *enrichment.VulnCorrelator
	catalog    *eventcatalog.Catalog
	ipEnricher *activity.IPEnricher

	// VulnMatches is a channel where VULNERABILITY_MATCH events are published.
	// Nil if vuln correlation is disabled.
	VulnMatches chan enrichment.VulnMatch
}

// connectorProfile defines normalization rules for a connector type
type connectorProfile struct {
	product     OcsfProduct
	classUID    int
	className   string
	fieldMap    map[string]string
	severityMap map[string]int
}

var connectorProfiles = map[string]connectorProfile{
	"crowdstrike_falcon": {
		product:   OcsfProduct{Name: "Falcon", VendorName: "CrowdStrike"},
		classUID:  2001,
		className: "Security Finding",
		fieldMap: map[string]string{
			"event_simpleName": "activity_name",
			"ComputerName":     "device.name",
			"UserName":         "actor.user.name",
			"SHA256HashData":   "file.fingerprints[0].value",
			"timestamp":        "time",
		},
		severityMap: map[string]int{
			"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Informational": 1,
		},
	},
	// 2001 and not 2002: the profile declared uid 2002 beside the caption
	// "Security Finding", and 2002 is Vulnerability Finding in every OCSF
	// version this service targets. A Sentinel incident is a detection, not
	// a vulnerability. Nothing downstream read the uid closely enough to
	// notice — both are category 2, so promotion was unaffected — but the
	// class_uid and class_name on every Sentinel event in the lake
	// contradicted each other, and a lake query filtering on 2002 would have
	// returned Sentinel incidents alongside Qualys and Tenable findings.
	"microsoft_sentinel": {
		product:   OcsfProduct{Name: "Sentinel", VendorName: "Microsoft"},
		classUID:  2001,
		className: "Security Finding",
		fieldMap: map[string]string{
			"TimeGenerated":     "time",
			"AlertName":         "message",
			"CompromisedEntity": "device.name",
			"Severity":          "severity",
		},
		severityMap: map[string]int{
			"High": 4, "Medium": 3, "Low": 2, "Informational": 1,
		},
	},
	// splunk_enterprise — raw Splunk *search result rows* (`_time`, `src`,
	// `dst`, `user`), not notables. It stays at 4001 Network Activity, which
	// means the fusion promoter does not promote it on class, and that is the
	// correct outcome rather than an oversight: a saved search can return any
	// rows at all, and promoting each one would turn a search result set into
	// an alert queue. A Splunk finding that has already passed Splunk's own
	// correlation arrives as connector type `splunk` at 2001 below, and is
	// promoted at Low and above.
	//
	// The severity map was literally empty. That changed nothing at runtime —
	// severity mapping already falls through to `_canonicalSeverityMap`, so a
	// row carrying `severity: "critical"` scores 5 and promotes on the
	// severity branch — but an empty map reads as an omission, and it was
	// diagnosed as one. Naming the shared ladder makes the profile state what
	// it does.
	//
	// What remains true: a row with **no** severity field at all scores
	// severity_id 0, and category 4 with severity 0 satisfies neither
	// promotion branch. Such an event is archived to the lake and never
	// alerts. That is intended, and it is no longer silent — the event
	// carries a `normalization_warnings` entry saying so (see
	// `unpromotableWarning`), and fusion logs the first occurrence of each
	// shape (`promoter.not_promoted`).
	"splunk_enterprise": {
		product:   OcsfProduct{Name: "Splunk Enterprise", VendorName: "Splunk"},
		classUID:  4001,
		className: "Network Activity",
		fieldMap: map[string]string{
			"_time": "time",
			"src":   "src_endpoint.ip",
			"dst":   "dst_endpoint.ip",
			"user":  "actor.user.name",
		},
		severityMap: _canonicalSeverityMap,
	},
	// splunk — connector type emitted by SplunkConnector (#528). Its
	// fetch_alerts already returns a canonical envelope (external_id / title /
	// severity / src_ip / hostname / created_at + the original row under
	// raw_event), so the field map reads those lowercase canonical keys, NOT
	// raw Splunk fields. Class 2001 (Security Finding, category 2) means the
	// fusion promoter promotes a notable as a vendor-asserted finding
	// regardless of severity, so a Medium notable is never silently dropped.
	"splunk": {
		product:   OcsfProduct{Name: "Splunk", VendorName: "Splunk"},
		classUID:  2001,
		className: "Security Finding",
		fieldMap: map[string]string{
			"title":       "message",
			"external_id": "finding.uid",
			"src_ip":      "src_endpoint.ip",
			"hostname":    "device.name",
		},
		severityMap: map[string]int{
			"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "informational": 1,
		},
	},
	// extrahop — ExtraHop RevealX 360 network detections (depth plan wave 2,
	// item 8.2). Class 2001 (Security Finding, category 2) for the same
	// reason the `splunk` profile above is: an NDR detection has already
	// passed the vendor's own correlation, so the fusion promoter promotes
	// it regardless of severity rather than dropping a mid-band detection.
	//
	// The field map reads the connector's own canonical envelope keys, not
	// raw vendor field names: `fetch_alerts` normalises before publishing,
	// so a map keyed on `risk_score` or `participants` would read nothing.
	//
	// Three severity entries and no `critical`, because ExtraHop publishes
	// three risk bands and no fourth: red 80-99, orange 31-79, yellow 1-30.
	// Adding a `critical` here would assert a tier the vendor never set,
	// which is the mirror of collapsing a vendor's real `critical` into
	// `high`. A detection with no risk score at all carries no severity
	// key, scores severity_id 0, and still promotes on category.
	"extrahop": {
		product:   OcsfProduct{Name: "RevealX 360", VendorName: "ExtraHop"},
		classUID:  2001,
		className: "Security Finding",
		fieldMap: map[string]string{
			"title":       "message",
			"description": "finding.desc",
			"external_id": "finding.uid",
			"src_ip":      "src_endpoint.ip",
			"dst_ip":      "dst_endpoint.ip",
			"hostname":    "device.name",
			"created_at":  "time",
		},
		severityMap: map[string]int{
			"high": 4, "medium": 3, "low": 2, "info": 1,
		},
	},
	"okta_system_log": {
		product:   OcsfProduct{Name: "Okta System Log", VendorName: "Okta"},
		classUID:  3002,
		className: "Authentication",
		fieldMap: map[string]string{
			"published":         "time",
			"actor.alternateId": "actor.user.email_addr",
			"actor.displayName": "actor.user.name",
			"client.ipAddress":  "src_endpoint.ip",
			"outcome.result":    "status",
		},
		severityMap: map[string]int{
			"ERROR": 4, "WARN": 3, "INFO": 1, "DEBUG": 1,
		},
	},
	"aws_security_hub": {
		product:   OcsfProduct{Name: "Security Hub", VendorName: "AWS"},
		classUID:  2001,
		className: "Security Finding",
		fieldMap: map[string]string{
			"UpdatedAt": "time",
			"Title":     "message",
			// Not `raw_data`: Normalize overwrites that slot unconditionally
			// with the serialized payload a few dozen lines after the field
			// map runs, so the Description was mapped and then discarded
			// every time (issue #1244). `finding.desc` is where every other
			// profile puts a vendor description and is what the fusion
			// promoter reads.
			"Description":    "finding.desc",
			"Severity.Label": "severity",
		},
		severityMap: map[string]int{
			"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFORMATIONAL": 1,
		},
	},
	// aisoc_sample — the batch the first-run wizard pushes.
	//
	// It goes through this door rather than being inserted into Postgres
	// precisely so it proves something: a console full of seeded rows
	// looks identical whether the pipeline works or is completely broken.
	// Running the real path means a first-run operator who sees alerts
	// has also seen ingest, normalisation, fusion and triage work.
	//
	// The vendor name says what it is. An alert from this batch is
	// attributed to "AiSOC (sample data)" in the console's own source
	// column, so a reader who never saw the wizard can still tell these
	// apart from real telemetry — honesty that does not depend on anyone
	// remembering context.
	//
	// 2001 for the same reason as the others at this class: these are
	// already-judged findings with a severity the wizard sets, not raw
	// telemetry waiting to be assessed.
	"aisoc_sample": {
		product:   OcsfProduct{Name: "Sample data", VendorName: "AiSOC"},
		classUID:  2001,
		className: "Security Finding",
		fieldMap: map[string]string{
			"created_at":  "time",
			"title":       "message",
			"description": "finding.desc",
			"external_id": "finding.uid",
			"severity":    "severity",
			"src_ip":      "src_endpoint.ip",
			"host":        "device.name",
			"user_name":   "actor.user.name",
		},
		severityMap: _canonicalSeverityMap,
	},
	// aws_cloudtrail — the audit log of the AWS account itself.
	//
	// It had no entry here, and the symptom found in live QA is worse than
	// "unmapped": every CloudTrail event collapsed into **one alert**. The
	// generic fallback produces a title of "Security Finding from
	// aws_cloudtrail" for every event and carries no vendor id, and the
	// alert id is a v5 UUID derived from that content — so a console login
	// and a DeleteTrail dedup onto the same row. A customer connecting
	// CloudTrail would see exactly one alert no matter what happened in
	// their account, which reads as a quiet estate rather than as a bug.
	//
	// Mapped from the connector's own lowercase keys (see
	// `services/connectors/app/connectors/aws_cloudtrail.py::normalize`),
	// not from raw CloudTrail field names: by the time ingest sees this the
	// connector has already flattened it.
	//
	// 2001 Security Finding rather than 3005/6003, because the connector
	// ships a curated ~80-event allow-list — it has already decided these
	// are security-relevant, which is the same reasoning that puts a Splunk
	// notable at 2001. Category 2 is promoted at Low and above, so an IAM policy
	// change does not need to clear a severity bar to reach a human.
	"aws_cloudtrail": {
		product:   OcsfProduct{Name: "CloudTrail", VendorName: "AWS"},
		classUID:  2001,
		className: "Security Finding",
		fieldMap: map[string]string{
			"created_at": "time",
			// `title` is the event name (ConsoleLogin, DeleteTrail), which
			// is what makes two events two alerts rather than one.
			"title":       "message",
			"description": "finding.desc",
			"external_id": "finding.uid",
			"severity":    "severity",
			"src_ip":      "src_endpoint.ip",
			"user_name":   "actor.user.name",
			"user_arn":    "actor.user.uid",
			"aws_region":  "cloud.region",
		},
		severityMap: _canonicalSeverityMap,
	},
	// ai_runtime / ai_guardrail — the customer's AI estate.
	//
	// Two profiles rather than one, and the split is load-bearing. Routine AI
	// activity (a tool call, a model invocation, an MCP request) is 6003 API
	// Activity: category 6, so should_promote() leaves it in the lake unless
	// severity reaches high, and analysts hunt it. A guardrail finding is 2001
	// Security Finding: category 2, which the promoter promotes at Low and above,
	// because something has already judged it worth a human's attention.
	//
	// Collapsing them would fail in one of two ways. All-2001 means a chatty
	// agent floods the alert queue with its own normal operation. All-6003
	// means a detected prompt injection sits silently in the lake.
	//
	// Field names match the ai-runtime.yaml / ai-finding.yaml webhook
	// templates so the pull and push paths produce the same OCSF shape.
	"ai_runtime": {
		product:   OcsfProduct{Name: "AI Runtime", VendorName: "AiSOC"},
		classUID:  6003,
		className: "API Activity",
		fieldMap: map[string]string{
			"agent_id":     "actor.process.name",
			"agent_name":   "actor.process.path",
			"on_behalf_of": "actor.user.name",
			"tool_name":    "activity_name",
			"model":        "metadata.product.feature.name",
			"provider":     "cloud.provider",
			"server_name":  "resource.name",
			"source_ip":    "src_endpoint.ip",
			"hostname":     "src_endpoint.hostname",
			"outcome":      "status_detail",
			"latency_ms":   "duration",
			"timestamp":    "time",
		},
		severityMap: map[string]int{
			"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "informational": 1,
		},
	},
	"ai_guardrail": {
		product:   OcsfProduct{Name: "AI Guardrail", VendorName: "AiSOC"},
		classUID:  2001,
		className: "Security Finding",
		fieldMap: map[string]string{
			"finding_id":   "finding.uid",
			"finding_type": "activity_name",
			"title":        "message",
			"description":  "finding.desc",
			"agent_id":     "actor.process.name",
			"on_behalf_of": "actor.user.name",
			"model":        "metadata.product.feature.name",
			"provider":     "cloud.provider",
			"server_name":  "resource.name",
			"source_ip":    "src_endpoint.ip",
			"hostname":     "src_endpoint.hostname",
			"timestamp":    "time",
		},
		severityMap: map[string]int{
			"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "informational": 1,
		},
	},
	// kubernetes_audit — Track D, v7.1.0.
	//
	// The apiserver POSTs a v1 EventList batch and we explode it into
	// individual events upstream of Normalize, so by the time we get
	// here `payload` is one audit.k8s.io/v1 Event JSON object. Class
	// 6003 is the OCSF "API Activity" class which is the right shape
	// for a request/response style event with verb + resource + actor.
	// Severity is derived from the connector's heuristic and arrives
	// as a lowercase string; the map below mirrors KubernetesAuditConnector
	// so on-prem file_tail and webhook events end up with the same
	// severity_id.
	// email_inbox — the pull side of the forwarded-email path.
	//
	// EmailInboxConnector.normalize() deliberately returns the message
	// envelope unchanged, because it is shaped for the email-forwarded.yaml
	// template rather than for the canonical connector envelope. That left it
	// as the one registered connector whose events reach neither a profile nor
	// the canonical branch, so strict mode rejected them outright and lenient
	// mode resolved a title and nothing else.
	//
	// The field map mirrors email-forwarded.yaml so the pull and push paths
	// produce the same OCSF shape, the same way ai_runtime mirrors
	// ai-runtime.yaml. Keep the two aligned.
	"email_inbox": {
		product:   OcsfProduct{Name: "Forwarded Email", VendorName: "Email"},
		classUID:  2001,
		className: "Security Finding",
		fieldMap: map[string]string{
			"subject":    "finding.title",
			"body":       "finding.desc",
			"message_id": "finding.uid",
			"from":       "actor.user.email_addr",
			"to":         "target_user.email_addr",
		},
		severityMap: map[string]int{
			"critical": 5, "high": 4, "medium": 3, "normal": 3, "low": 2, "info": 1, "informational": 1,
		},
	},
	// A tripped honeytoken, pushed by services/honeytokens
	// (GHSA-9q6p-m345-h3hj). Without an entry here the event falls to the
	// lenient fallback, which files it as category 4 Network Activity with
	// an empty severity map, and `should_promote()` requires category 2 or
	// severity_id >= 4 — so the trip would be archived to the lake and
	// silently never become an alert. That is the same invisible outcome the
	// advisory is about, one layer down, which is why the profile ships with
	// the push rather than after it.
	//
	// 2001 Security Finding, and the severity is not read from the payload:
	// nothing legitimately touches a honeytoken. There is no benign reading
	// of the event, so there is no ladder to map and the floor is `critical`.
	"honeytoken": {
		product:   OcsfProduct{Name: "Honeytokens", VendorName: "AiSOC"},
		classUID:  2001,
		className: "Security Finding",
		fieldMap: map[string]string{
			"token_name":    "finding.title",
			"trigger_id":    "finding.uid",
			"token_type":    "activity_name",
			"source_ip":     "src_endpoint.ip",
			"triggered_at":  "time",
			"honeytoken_id": "finding.related_events[0].uid",
		},
		severityMap: map[string]int{
			"critical": 5,
		},
	},
	"kubernetes_audit": {
		product:   OcsfProduct{Name: "Kubernetes Audit", VendorName: "Kubernetes"},
		classUID:  6003,
		className: "API Activity",
		fieldMap: map[string]string{
			"auditID":             "finding.uid",
			"verb":                "activity_name",
			"user.username":       "actor.user.name",
			"objectRef.resource":  "finding.title",
			"objectRef.namespace": "cloud.account.uid",
			"objectRef.name":      "resource.name",
			"sourceIPs.0":         "src_endpoint.ip",
			"userAgent":           "http_request.user_agent",
			"responseStatus.code": "status_code",
			"stage":               "status_detail",
			"stageTimestamp":      "time",
		},
		severityMap: map[string]int{
			"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "informational": 1,
		},
	},
}

// New creates a new Normalizer instance and loads the ATT&CK corpus.
func New(cfg *config.Config) (*Normalizer, error) {
	// Best-effort ATT&CK corpus load — normalizer works without it
	if err := attck.Load(cfg.AttckDataPath); err != nil {
		log.Warn().Err(err).Msg("ATT&CK corpus unavailable; technique enrichment disabled")
	}

	// The event catalogue, at boot. A parse failure is fatal rather than
	// logged: a half-loaded catalogue answers "never seen" for every type
	// in the file that failed, which is indistinguishable from a source
	// nobody has classified, and the warning that said so would have
	// scrolled past weeks earlier.
	catalog, err := eventcatalog.Load()
	if err != nil {
		return nil, fmt.Errorf("event catalogue: %w", err)
	}
	log.Info().
		Int("sources", len(catalog.Sources())).
		Int("event_types", catalog.Size()).
		Msg("event classification catalogue loaded")

	n := &Normalizer{
		cfg:     cfg,
		version: "1.1.0",
		catalog: catalog,
		ipEnricher: activity.NewIPEnricher(
			cfg.EnrichmentServiceURL,
			cfg.ServiceToken,
			time.Duration(cfg.EnrichmentCacheTTLSecs)*time.Second,
			time.Duration(cfg.EnrichmentTimeoutSeconds)*time.Second,
		),
	}
	if n.ipEnricher != nil {
		log.Info().Str("url", cfg.EnrichmentServiceURL).Msg("IP geography/ASN/reputation enrichment enabled for the activity projection")
	}

	// Set up Shodan enrichment if configured
	if cfg.ShodanEnrichEnabled && cfg.ShodanAPIKey != "" {
		n.shodan = enrichment.NewShodanEnricher(
			cfg.ShodanAPIKey,
			time.Duration(cfg.ShodanCacheExpirySecs)*time.Second,
		)
		log.Info().Msg("Shodan enrichment enabled")
	}

	// Set up vulnerability correlation
	if cfg.VulnCorrelEnabled {
		n.vulnCorrel = enrichment.NewVulnCorrelator()
		n.VulnMatches = make(chan enrichment.VulnMatch, 256)

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := n.vulnCorrel.LoadKEV(ctx); err != nil {
			log.Warn().Err(err).Msg("CISA KEV load failed; vulnerability correlation disabled")
			n.vulnCorrel = nil
			close(n.VulnMatches)
			n.VulnMatches = nil
		} else {
			log.Info().Int("entries", n.vulnCorrel.Size()).Msg("CISA KEV catalogue loaded")
		}
	}

	return n, nil
}

// Canonical connector-envelope handling.
//
// Pull connectors normalize inside their own fetch_alerts and emit a canonical
// envelope (source + raw_event + external_id/title/severity/src_ip/hostname/
// created_at), NOT a raw vendor row. Only a handful of connector types have a
// hand-written raw profile above, so historically every other connector (incl.
// CrowdStrike and Okta, whose profile keys never matched their connector ids)
// fell to the generic Network-Activity profile and lost its class + severity.
// We instead detect the envelope and map its canonical fields directly,
// defaulting to an OCSF Security Finding (class 2001, category 2) so vendor
// alerts promote regardless of severity.
var _canonicalSeverityMap = map[string]int{
	"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "informational": 1,
}

var _canonicalFieldMap = map[string]string{
	"title":       "message",
	"external_id": "finding.uid",
}

// _canonicalAliases fills one OCSF destination from the first connector field
// that carries a value, in declared order.
//
// This is a slice and not more fieldMap entries because Go randomises map
// iteration: three entries pointing at actor.user.name would resolve to a
// different one of them per process, which is a correctness bug that only
// shows up as flakiness. Declared order is the precedence.
//
// The aliases exist because the canonical map recognised only `actor`, and a
// count across the 68 canonical-envelope connectors found 40 using `actor`
// but 11 using `username` or `user`. Those eleven lost their identity on the
// way through, and the fusion correlation key is {tenant}:{entity}:{tactic},
// so a missing actor does not merely blank a column — it collapses the
// entity segment to "unknown" and every one of that connector's alerts
// correlates into the same bucket.
//
// The dotted sources dig one level for a scalar. Replaying the registry's 84
// connectors through normalize() found 14 emitting `actor`, and four of those
// emit it as the vendor's nested object rather than a name. A bare key alone
// would hand that object to setNestedField and write a map into a slot the
// entity extractor reads as a name, so each bare key is followed by the
// scalar-bearing paths underneath it.
var _canonicalAliases = []struct {
	dst     string
	sources []string
}{
	{"actor.user.name", []string{"actor", "actor.name", "actor.displayName", "actor.username", "username", "user", "user.name", "user.username", "user_name"}},
	{"device.name", []string{"hostname", "host", "host.name", "device_name", "device", "device.name", "device.hostname", "target_hostname"}},
	{"src_endpoint.ip", []string{"src_ip", "source_ip", "client_ip", "src_endpoint.ip", "client.ipAddress"}},
	// Issue #1718. A directory-audit event names the object that *changed*
	// separately from the principal that changed it, and nothing read those
	// fields: the fusion promoter builds an alert's username from
	// `actor.user.name` and its hostname from `device.name`, so a connector's
	// target reached no column, no entity and no correlation key. Ten alerts
	// measured from one Entra tenant named the Microsoft service that
	// performed the change and nothing else.
	//
	// `target_hostname` above, and deliberately not `target_name`: the latter
	// is the display name of whatever the target happens to be, so reading it
	// as a device would put a person's name in the host column of every
	// user-management event. Deciding which targets are devices belongs to
	// the connector, which knows its vendor's type vocabulary; this layer
	// reads a name that means exactly one thing. It sits last in that list,
	// so a connector that identifies its own actor device keeps it.
	{"target_user.name", []string{"target_user", "target_username", "target_user.name"}},
	// Not identity, but the same fill-the-blank rule and the same reason to
	// run everywhere. A vendor profile names the field its vendor's rows use
	// — crowdstrike_falcon reads event_simpleName, not title — so a pushed
	// payload that reaches a vendor profile left `message` empty and the
	// promoter fell back to generating "Security Finding from <product>",
	// discarding the title the caller actually sent. These two are the same
	// pair _canonicalFieldMap declares; listing them here extends their reach
	// to the vendor profiles without giving them a second mechanism.
	{"message", []string{"title"}},
	{"finding.uid", []string{"external_id"}},
	// Issue #1244. Nothing mapped a top-level `description` onto any OCSF
	// slot outside the handful of profiles that name it, so a pushed event
	// carrying both a title and a description arrived with only the title —
	// and the fusion promoter, finding no description anywhere, fell back to
	// `message`, which is the title. The alert then showed one sentence
	// twice. `finding.desc` is the destination the profiles that *do* map it
	// already use (aisoc_sample, ai_guardrail, email_inbox, cloudtrail), and
	// it is the first slot promoter._description reads after the payload.
	{"finding.desc", []string{"description"}},
	// Issue #2139. The observed URL — what the vendor says was visited,
	// clicked or served — reaches the OCSF path the fusion lake writer
	// projects into the lake's `url` column, which the retro-hunt URL sweep
	// reads. `http_request.url.text` is the same namespace the
	// kubernetes_audit profile already uses for `http_request.user_agent`,
	// and the nesting matches OCSF's http_request/url objects.
	//
	// The source is `http_url` and deliberately NOT the bare `url` key:
	// three connectors (ExtraHop, GitLab, Vectra) emit `url` meaning a
	// *console permalink* — a link to the vendor's own UI — and a permalink
	// in an observed-URL column is junk wearing telemetry's clothes. A
	// connector that means "the user touched this URL" says `http_url`, and
	// says nothing when its vendor record carries none.
	{"http_request.url.text", []string{"http_url"}},
}

var _hexDigits = regexp.MustCompile(`^[a-f0-9]+$`)

// validHex returns v as a lower-cased hex string of exactly length chars, or
// "". A placeholder like "N/A", an empty string or a non-hex value is not a
// hash and yields "" — an absent hash is never guessed.
func validHex(v interface{}, length int) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) == length && _hexDigits.MatchString(s) {
		return s
	}
	return ""
}

// fileFingerprints builds the OCSF file.fingerprints list from the canonical
// hash keys an EDR connector emits — sha256 / sha1 / md5, strongest first so
// fingerprints[0].value — the one value the fusion promoter's
// _first_file_hash and the lake writer's _first_hash read — is the strongest
// available. A connector that emits only a generic file_hash is typed by its
// hex length.
//
// This exists because canonical-envelope events bypass the profile field maps
// entirely, and because a single scalar mapping cannot build the full
// algorithm-tagged list ({algorithm_id, algorithm, value} per hash, strongest
// first) from several hash keys at once. setNestedField originally had no
// list syntax either — a "file.fingerprints[0].value" destination wrote a
// literal "fingerprints[0]" key — which is why the hash reached no IOC, no
// enrichment and no confidence score until projected here; the setter has
// since learned `name[index]` segments, but only the profile path uses it.
func fileFingerprints(payload map[string]interface{}) []map[string]interface{} {
	type hashSpec struct {
		key    string
		algoID int
		algo   string
		length int
	}
	specs := []hashSpec{
		{"sha256", 3, "SHA-256", 64},
		{"sha1", 2, "SHA-1", 40},
		{"md5", 1, "MD5", 32},
	}
	var out []map[string]interface{}
	seen := map[string]bool{}
	add := func(algoID int, algo, value string) {
		if value == "" || seen[value] {
			return
		}
		seen[value] = true
		out = append(out, map[string]interface{}{
			"algorithm_id": algoID,
			"algorithm":    algo,
			"value":        value,
		})
	}
	for _, s := range specs {
		add(s.algoID, s.algo, validHex(payload[s.key], s.length))
	}
	// A connector that names only the generic file_hash: identify the
	// algorithm by the hex length, and stop at the first that matches.
	if fh, ok := payload["file_hash"]; ok {
		for _, s := range specs {
			if v := validHex(fh, s.length); v != "" {
				add(s.algoID, s.algo, v)
				break
			}
		}
	}
	return out
}

// connectorTypeAliases maps a connector identifier the connectors service
// actually declares onto the profile key that carries its vendor field map.
//
// Two vocabularies grew up either side of the wire. services/connectors
// declares `crowdstrike` and `okta`; this file keyed their profiles
// `crowdstrike_falcon` and `okta_system_log`, and so does the rest of the
// platform — packages/types' ConnectorType union, the CLI's default, the
// graph extractor and the actions credential resolver all use the longer
// names. Renaming either side breaks the other, so both resolve instead.
//
// Without this an event whose connector_type is the name the product itself
// advertises — including the one the README tells a new user to paste — missed
// the profile lookup and fell to the generic fallback, taking generic vendor
// attribution with it.
//
// `splunk` is deliberately absent: it has its own profile for the canonical
// envelope SplunkConnector emits, which is a different shape from the raw
// rows `splunk_enterprise` maps.
var connectorTypeAliases = map[string]string{
	"crowdstrike": "crowdstrike_falcon",
	"okta":        "okta_system_log",
}

// connectorTypeCanonical folds an alternate spelling of a connector type onto
// the identifier services/connectors declares, before anything keys off it.
//
// connectorTypeAliases above solves the opposite direction: a declared id that
// needs to reach a longer-named profile. This map exists because a third name
// space — packages/types' ConnectorType union, the console's older vocabulary —
// spells several sources differently from the connector that ingests them, and
// those spellings reached nothing at all. `ibm_qradar` is not a profile key and
// no connector declares it, so in strict mode the normalizer rejected it and in
// lenient mode it produced a vendor named "ibm_qradar" — a second, parallel
// alert source for the same QRadar deployment that `qradar` already feeds.
//
// Each entry names the same product on both sides, which is what makes folding
// them safe: the connector's own connector_name is the long form (`qradar` is
// "IBM QRadar", `chronicle` is "Google Chronicle", `syslog_cef` is
// "Syslog / CEF"). Resolution happens once, at the top of Normalize, so the
// profile lookup, the alias map, connectorOCSFClass and the product
// identity on the canonical path all agree on one name.
//
// `palo_alto_cortex` was the one entry that named a vendor rather than a
// product, and Palo Alto ships two the platform can ingest: `cortex_xdr` and
// `cortex_xsiam`. It folds onto Cortex XDR, and the record is:
//
//   - the spelling entered packages/types in the initial-release commit
//     (2026-05-01), before either connector existed — `cortex_xsiam` landed
//     2026-05-07 and `cortex_xdr` 2026-05-08 — so it was aspirational vendor
//     vocabulary, not a reference to a connector somebody had wired;
//   - outside this map, the union and the changelog, the string appears
//     nowhere in the tree and never has: no console code, no saved connector
//     instance, no seed row, no API catalog entry, no fixture. Nothing
//     emitting it can be misrouted, because nothing emits it;
//   - where the console does name the product it says "Cortex XDR" (the
//     landing catalog lists it under EDR and lists no XSIAM), which matches
//     CortexXDRConnector's own description, "Palo Alto Cortex XDR incidents
//     via the public REST API";
//   - XSIAM is a SIEM reachable under its own id, so nothing is lost: a
//     deployment that means XSIAM says `cortex_xsiam` and always could.
var connectorTypeCanonical = map[string]string{
	"google_chronicle": "chronicle",
	"ibm_qradar":       "qradar",
	"palo_alto_cortex": "cortex_xdr",
	"slack":            "slack_audit",
	"syslog":           "syslog_cef",
}

// canonicalConnectorType resolves an alternate spelling to the declared id.
func canonicalConnectorType(connectorType string) string {
	if canonical, ok := connectorTypeCanonical[connectorType]; ok {
		return canonical
	}
	return connectorType
}

func isCanonicalEnvelope(p map[string]interface{}) bool {
	if p == nil {
		return false
	}
	_, hasRaw := p["raw_event"]
	_, hasSource := p["source"]
	return hasRaw && hasSource
}

// genericProfile is the fallback for a connector type with no declared
// profile. It replaces a borrow of the splunk_enterprise profile, which was
// wrong in two compounding ways.
//
// First, attribution: splunk_enterprise stamps
// OcsfProduct{Name: "Splunk Enterprise", VendorName: "Splunk"}, and the
// promoter derives alert.source from metadata.product. Every profile-less
// connector's alerts therefore read as coming from Splunk. Only eight profiles
// are declared, so that was the majority of the catalogue.
//
// Second, and worse, promotion: splunk_enterprise is classUID 4001 (Network
// Activity) with an EMPTY severityMap. should_promote() requires OCSF category
// 2 or severity_id >= 4, and an empty map yields severity_id 0 — so category 4
// with severity 0 can satisfy neither branch. Those events were archived to the
// lake and could never become alerts, silently, for any connector without a
// profile.
//
// The generic profile uses 2001 Security Finding because a connector's
// fetch_alerts() contract is to return findings rather than raw telemetry, and
// carries the five-tier severity ladder so a vendor severity string maps.
// Product identity is derived from the connector type, so attribution is at
// worst uninformative rather than actively wrong.
func genericProfile(connectorType string) connectorProfile {
	name := connectorType
	if name == "" {
		name = "Connector"
	}
	return connectorProfile{
		product:     OcsfProduct{Name: name, VendorName: name},
		classUID:    2001,
		className:   "Security Finding",
		fieldMap:    _canonicalFieldMap,
		severityMap: _canonicalSeverityMap,
	}
}

// Mirrors the fusion promotion policy in
// services/fusion/app/services/promoter.py: OCSF category 2 (Findings) is
// promoted at severity_id >= 2 (Low) by default, or when it carries no
// severity at all; anything else needs severity_id >= 4. Fusion can move the
// Findings floor per deployment (AISOC_FINDINGS_MIN_SEVERITY_ID) or per
// connector, so the warning here names the default and the knob.
//
// Duplicated rather than shared because the two services do not share a
// runtime, and kept honest by TestUnpromotableWarningMatchesFusionPolicy,
// which walks the same table the Python constants describe.
const (
	findingsCategory     = 2
	promoteSeverityFloor = 4
	// findingsSeverityFloor is fusion's default, _FINDINGS_FLOOR_DEFAULT.
	findingsSeverityFloor = 2
)

// unpromotableWarning describes, on the event itself, why this event can never
// become an alert — or returns "" when it can.
//
// The gap this closes: an operator connects a source, telemetry flows into the
// lake, no alert ever appears, and nothing anywhere says why. The fusion
// promoter now logs the first event of each shape, but that is one service
// away from the person reading their connector's output; this rides on the
// envelope, lands in the lake beside the event, and survives in storage rather
// than scrolling past in a log.
//
// Deliberately narrow: only events failing **both** promotion branches get a
// warning, so routine informational telemetry that is *meant* to stay in the
// lake and has a severity does not acquire one.
func unpromotableWarning(classUID int, severityID interface{}) string {
	sev, ok := severityID.(int)
	if classUID/1000 == findingsCategory {
		if ok && sev > 0 && sev < findingsSeverityFloor {
			return fmt.Sprintf(
				"not promoted by default: OCSF class %d is a Finding, but severity_id %d is below fusion's default Findings floor of %d; lower AISOC_FINDINGS_MIN_SEVERITY_ID (or set AISOC_FINDINGS_MIN_SEVERITY_BY_CONNECTOR) on fusion to promote it",
				classUID, sev, findingsSeverityFloor,
			)
		}
		return ""
	}
	if ok && sev >= promoteSeverityFloor {
		return ""
	}
	return fmt.Sprintf(
		"not promotable to an alert: OCSF class %d is category %d, not %d (Findings), and severity_id %d is below the promote floor of %d; this event is archived to the event lake only",
		classUID, classUID/1000, findingsCategory, sev, promoteSeverityFloor,
	)
}

// canonicalProfile builds the profile for a connector-normalized envelope.
//
// The class comes from `connectorOCSFClass` in ocsf_classes.go, which carries
// a decision for every connector the registry declares — either the OCSF
// class its telemetry is, or a recorded reason it stays on the Security
// Finding default. That default is category 2, which fusion promotes
// unconditionally, so a source left on it silently turns every routine record
// it emits into an alert. The table replaced a five-entry override map; see
// the file header for the promotion mechanism and
// `scripts/check_ocsf_class_coverage.py` for the gate that keeps it complete.
func canonicalProfile(connectorType string) connectorProfile {
	classUID, className := classSecurityFinding, "Security Finding"
	if class, ok := ocsfClassForConnector(connectorType); ok {
		classUID, className = class.uid, class.caption
	}
	name := connectorType
	if name == "" {
		name = "Connector"
	}
	return connectorProfile{
		product:     OcsfProduct{Name: name, VendorName: name},
		classUID:    classUID,
		className:   className,
		fieldMap:    _canonicalFieldMap,
		severityMap: _canonicalSeverityMap,
	}
}

// Normalize converts a raw event to a NormalizedEvent
func (n *Normalizer) Normalize(raw *RawEvent) (*NormalizedEvent, error) {
	if raw.TenantID == "" {
		return nil, fmt.Errorf("tenant_id is required")
	}

	// One name from here down. An alternate spelling that reached nothing is
	// folded onto the declared id before the profile lookup, the alias map or
	// the canonical class override get to disagree about which source this is.
	connectorType := canonicalConnectorType(raw.ConnectorType)

	var profile connectorProfile
	isCanonical := isCanonicalEnvelope(raw.Payload)
	if isCanonical {
		// Connector-normalized envelope: map its canonical fields directly.
		profile = canonicalProfile(connectorType)
	} else {
		var ok bool
		profile, ok = connectorProfiles[connectorType]
		if !ok {
			if aliased, isAlias := connectorTypeAliases[connectorType]; isAlias {
				profile, ok = connectorProfiles[aliased]
			}
		}
		if !ok {
			if n.cfg.NormalizerMode == "strict" {
				return nil, fmt.Errorf("unknown connector type: %s", raw.ConnectorType)
			}
			// Lenient: a vendor-neutral generic profile. This used to borrow
			// splunk_enterprise, which mis-attributed every profile-less
			// connector to Splunk and — because that profile is category 4
			// with an empty severity map — made its events unpromotable.
			profile = genericProfile(connectorType)
			log.Warn().Str("connector_type", raw.ConnectorType).Msg("Using generic profile for unknown connector")
		}
	}

	warnings := []string{}
	ocsf := make(map[string]interface{})

	// Set base OCSF fields
	ocsf["class_uid"] = profile.classUID
	ocsf["class_name"] = profile.className
	ocsf["category_uid"] = profile.classUID / 1000
	ocsf["activity_id"] = 1

	eventTime := raw.ReceivedAt
	if t, ok := raw.Payload["time"].(string); ok && t != "" {
		eventTime = t
	} else if t, ok := raw.Payload["timestamp"].(string); ok && t != "" {
		eventTime = t
	} else if t, ok := raw.Payload["created_at"].(string); ok && t != "" {
		// Canonical connector envelopes (e.g. Splunk, #528) carry the event
		// time under created_at; honor it so the notable's event time survives.
		eventTime = t
	}
	ocsf["time"] = normalizeTime(eventTime)
	ocsf["ingest_time"] = time.Now().UTC().Format(time.RFC3339Nano)

	// Apply field mappings
	for srcField, dstField := range profile.fieldMap {
		if val := getNestedField(raw.Payload, srcField); val != nil {
			setNestedField(ocsf, dstField, val)
		}
	}

	// Resolve identity aliases in declared order for every profile, filling
	// only destinations the field map left empty.
	//
	// This used to run for canonical envelopes alone, which left the generic
	// fallback resolving nothing but title and external_id. Everything
	// downstream is keyed on identity — entity extraction, the Investigation
	// Rail's pivots, the {tenant}:{entity}:{tactic} correlation key, the
	// entity graph, UEBA — so an event that arrives through the fallback
	// became an alert with no host, no user and no IP, and nobody could pivot
	// from it. The alert appears, which is what makes it look like it worked.
	//
	// Filling only empty destinations is what keeps this safe to run over the
	// hand-written vendor profiles too: a profile that names its own field for
	// a slot always wins, and the aliases reach only the slots it left blank.
	for _, alias := range _canonicalAliases {
		if getNestedField(ocsf, alias.dst) != nil {
			continue
		}
		if val, found := firstIdentityString(raw.Payload, alias.sources); found {
			setNestedField(ocsf, alias.dst, val)
		}
	}

	// Project the file hash into OCSF file.fingerprints — the primary IOC on
	// an EDR detection, which the fusion promoter and the lake writer read as
	// fingerprints[0].value. EDR connectors emit it in the canonical envelope
	// under sha256 / sha1 / md5 (or file_hash), but no alias carried it and the
	// alias setter cannot build a list, so the hash became no IOC. Fill it only
	// when a vendor profile has not already set the list.
	if file, _ := ocsf["file"].(map[string]interface{}); file == nil || file["fingerprints"] == nil {
		if fps := fileFingerprints(raw.Payload); len(fps) > 0 {
			file, ok := ocsf["file"].(map[string]interface{})
			if !ok {
				file = map[string]interface{}{}
				ocsf["file"] = file
			}
			file["fingerprints"] = fps
		}
	}

	// Map severity. A vendor profile's own ladder wins; the shared five-tier
	// ladder is consulted only when that ladder has no entry for the value.
	//
	// The fallback matters because a profile's ladder is spelled the way its
	// vendor spells it — crowdstrike_falcon's is capitalised — while a pushed
	// payload is written by whoever is pushing, and the README's is lowercase.
	// Without the fallback a "high" that the ladder spells "High" scores 0 and
	// renders as Unknown. Case folding alone would not do: the shared ladder
	// keeps `critical` a distinct fifth tier, so a vendor-native critical maps
	// to critical rather than collapsing into high.
	if sevField, ok := raw.Payload["severity"].(string); ok {
		sevID, found := profile.severityMap[sevField]
		if !found {
			sevID, found = _canonicalSeverityMap[strings.ToLower(strings.TrimSpace(sevField))]
		}
		if found {
			ocsf["severity_id"] = sevID
			ocsf["severity"] = sevField
		} else {
			ocsf["severity_id"] = 0
			ocsf["severity"] = "Unknown"
			warnings = append(warnings, fmt.Sprintf("unmapped severity: %s", sevField))
		}
	} else {
		ocsf["severity_id"] = 0
		ocsf["severity"] = "Unknown"
	}

	// An event that provably cannot become an alert says so, on the event.
	if w := unpromotableWarning(profile.classUID, ocsf["severity_id"]); w != "" {
		warnings = append(warnings, w)
	}

	// The event classification, from the catalogue read at boot.
	if classification, warning := n.classify(connectorType, raw.Payload); classification != nil {
		ocsf["event_classification"] = classification
	} else if warning != "" {
		warnings = append(warnings, warning)
	}

	// The activity projection: who acted, what kind of actor they were, what
	// they did, to which resource, from where, with what outcome.
	//
	// Built after the field map and the identity aliases have run, because
	// it reads the reconciled OCSF identity alongside the vendor's own
	// record — the vendor record is the only place the identity-type fields
	// live, and the OCSF event is the only place the cross-vendor aliasing
	// has already happened.
	act := activity.Project(connectorType, raw.Payload, ocsf)
	if n.ipEnricher != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		n.ipEnricher.Enrich(ctx, raw.TenantID, &act.Location)
		cancel()
	}
	ocsf["activity"] = act

	// Set metadata
	ocsf["metadata"] = map[string]interface{}{
		"version":       n.version,
		"product":       profile.product,
		"tenant_uid":    raw.TenantID,
		"ingested_time": time.Now().UTC().Format(time.RFC3339),
	}

	ocsf["tenant_uid"] = raw.TenantID
	ocsf["source_connector_id"] = raw.ConnectorID
	// Replay-stable id: derived from tenant + connector + a stable vendor id
	// (see generateEventID). Reused as the envelope ID + Kafka key below so a
	// re-ingested event dedups end-to-end (Kafka key + ClickHouse event_id).
	eventID := generateEventID(raw)
	ocsf["event_id"] = eventID

	// Preserve raw data
	if rawBytes, err := json.Marshal(raw.Payload); err == nil {
		ocsf["raw_data"] = string(rawBytes)
	}

	// ATT&CK technique enrichment.
	//
	// The whole block used to sit behind `attck.Loaded()` and each id behind
	// `attck.Lookup(tid) != nil`, so a deployment that cannot reach
	// raw.githubusercontent.com — air-gapped, egress-filtered, or simply
	// offline at boot — published `mitre_techniques: []` on every event
	// forever, whatever the vendor sent (issue #1244).
	//
	// A well-formed id is now carried either way. What the corpus adds is the
	// technique name, its tactics and its URL; what the vendor asserted is
	// the id, and dropping the vendor's assertion because we could not look
	// it up loses information we were handed. `verified` says which is which
	// so a reader is never told an unconfirmed id was confirmed.
	if techIDs := extractTechniqueIDs(raw.Payload); len(techIDs) > 0 {
		if enriched := EnrichTechniqueIDs(techIDs); len(enriched) > 0 {
			ocsf["mitre_attck"] = enriched
		}
	}

	// Shodan enrichment (non-blocking; best-effort)
	var shodanCVEs []string
	if n.shodan != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ocsf = n.shodan.Enrich(ctx, ocsf)
		cancel()

		// Collect CVEs from Shodan result for vuln correlation
		if shodanBlock, ok := ocsf["shodan"].(map[string]interface{}); ok {
			if cves, ok := shodanBlock["cves"].([]string); ok {
				shodanCVEs = cves
			}
		}
	}

	// Vulnerability correlation — emit to VulnMatches channel
	if n.vulnCorrel != nil {
		matches := n.vulnCorrel.Correlate(ocsf, shodanCVEs)
		for _, m := range matches {
			select {
			case n.VulnMatches <- m:
			default:
				// Channel full — drop to avoid blocking ingest pipeline
				log.Warn().Str("cve", m.CVE).Msg("VulnMatches channel full; dropping match")
			}
		}
		if len(matches) > 0 {
			ocsf["vulnerability_matches"] = matches
		}
	}

	return &NormalizedEvent{
		ID:                    eventID,
		ConnectorID:           raw.ConnectorID,
		TenantID:              raw.TenantID,
		OcsfEvent:             ocsf,
		NormalizationVersion:  n.version,
		NormalizationWarnings: warnings,
	}, nil
}

// EnrichTechniqueIDs builds the `mitre_attck` block from already-validated
// technique ids. Corpus-confirmed ids carry the technique name, tactics and
// URL with verified:true; a well-formed id the corpus cannot confirm is
// carried with verified:false, because dropping a vendor's assertion over a
// failed lookup loses information we were handed (issue #1244). Factored out
// of Normalize so the inbox template path publishes the identical block —
// one shape for fusion's _mitre() to read, however the event arrived.
func EnrichTechniqueIDs(ids []string) []map[string]interface{} {
	var enriched []map[string]interface{}
	for _, tid := range ids {
		if tech := attck.Lookup(tid); tech != nil {
			enriched = append(enriched, map[string]interface{}{
				"technique_id":   tech.ID,
				"technique_name": tech.Name,
				"tactic_ids":     tech.TacticIDs,
				"tactic_names":   tech.TacticNames,
				"url":            tech.URL,
				"verified":       true,
			})
			continue
		}
		enriched = append(enriched, map[string]interface{}{
			"technique_id": tid,
			"verified":     false,
		})
	}
	return enriched
}

// TechniqueIDsFromPaths collects ATT&CK technique ids from the given payload
// dot-paths, each holding a single string or a list of strings, validated by
// shape and deduplicated in encounter order.
//
// This is the inbox-template counterpart of extractTechniqueIDs below: the
// template path maps only fields a template declares, so the template names
// the exact paths its vendor uses (Agentmetry carries a list at
// detection.technique_ids and a single id at tool.mitre.technique_id) rather
// than scanning the flat candidate-key list a pushed payload uses. The shape
// check is the same one, which is what keeps a MITRE ATLAS id (AML.T****) or
// a tactic id (TA####) out of an ATT&CK-typed field on both paths.
func TechniqueIDsFromPaths(payload map[string]interface{}, paths []string) []string {
	seen := map[string]struct{}{}
	var results []string
	appendID := func(candidate string) {
		tid := normalizeTechniqueID(candidate)
		if tid == "" {
			return
		}
		if _, dup := seen[tid]; dup {
			return
		}
		seen[tid] = struct{}{}
		results = append(results, tid)
	}
	for _, path := range paths {
		switch v := getNestedField(payload, path).(type) {
		case string:
			appendID(v)
		case []interface{}:
			for _, item := range v {
				if s, ok := item.(string); ok {
					appendID(s)
				}
			}
		}
	}
	return results
}

// extractTechniqueIDs scans common fields in a raw payload for ATT&CK technique IDs.
func extractTechniqueIDs(payload map[string]interface{}) []string {
	seen := map[string]struct{}{}
	var results []string

	// `techniques` and `technique` are the bare forms a pushed payload uses
	// (issue #1244: a CrowdStrike-shaped event sending
	// `techniques: ["T1003.001"]` produced `mitre_techniques: []`). The list
	// was all prefixed or suffixed spellings and had no entry for the plain
	// noun, singular or plural.
	//
	// `tactic_id` is kept for the payload that files a technique under it,
	// but a genuine tactic id no longer survives normalizeTechniqueID.
	candidateKeys := []string{
		"technique_id", "mitre_technique", "attck_technique", "tactic_id",
		"mitre_techniques", "attack_technique", "techniques", "technique",
	}
	for _, key := range candidateKeys {
		val, ok := payload[key]
		if !ok {
			continue
		}
		switch v := val.(type) {
		case string:
			if tid := normalizeTechniqueID(v); tid != "" {
				if _, dup := seen[tid]; !dup {
					seen[tid] = struct{}{}
					results = append(results, tid)
				}
			}
		case []interface{}:
			for _, item := range v {
				if s, ok := item.(string); ok {
					if tid := normalizeTechniqueID(s); tid != "" {
						if _, dup := seen[tid]; !dup {
							seen[tid] = struct{}{}
							results = append(results, tid)
						}
					}
				}
			}
		}
	}
	return results
}

// techniqueIDRe is the exact ATT&CK technique shape: T followed by four
// digits, optionally a three-digit sub-technique.
//
// The check used to be a length range ("leading T, 5–7 characters before the
// dot"), which also accepted `TA0006` — a *tactic* id — and `T10591`. That
// was harmless only because every id then had to survive attck.Lookup, which
// has no entry for either, so the loose ones were filtered downstream. Since
// issue #1244 a well-formed id is carried even when the corpus cannot confirm
// it, so the shape check is now the only filter and has to be exact.
var techniqueIDRe = regexp.MustCompile(`^T\d{4}(?:\.\d{3})?$`)

// normalizeTechniqueID extracts a clean ATT&CK technique ID from a string.
func normalizeTechniqueID(s string) string {
	s = strings.TrimSpace(strings.ToUpper(s))
	if techniqueIDRe.MatchString(s) {
		return s
	}
	return ""
}

// normalizeTime attempts to parse and re-format a timestamp as RFC3339
func normalizeTime(t string) string {
	formats := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.000Z",
		"2006-01-02T15:04:05Z",
		"2006-01-02 15:04:05",
		"01/02/2006 15:04:05",
	}
	for _, f := range formats {
		if parsed, err := time.Parse(f, t); err == nil {
			return parsed.UTC().Format(time.RFC3339Nano)
		}
	}
	return time.Now().UTC().Format(time.RFC3339Nano)
}

// getNestedField retrieves a value from a nested map using dot notation
func getNestedField(m map[string]interface{}, path string) interface{} {
	parts := strings.SplitN(path, ".", 2)
	key, index, indexed := splitPathSegment(parts[0])
	val, ok := m[key]
	if !ok {
		return nil
	}
	if indexed {
		list, ok := val.([]interface{})
		if !ok || index < 0 || index >= len(list) {
			return nil
		}
		val = list[index]
	}
	if len(parts) == 1 {
		return val
	}
	if nested, ok := val.(map[string]interface{}); ok {
		return getNestedField(nested, parts[1])
	}
	return nil
}

// setNestedField sets a value in a nested map using dot notation. A segment of
// the form `name[index]` descends into element `index` of the list under
// `name`, creating (and nil-padding) the list as needed — so a destination
// like `file.fingerprints[0].value` builds `{file: {fingerprints: [{value}]}}`
// rather than a sibling map keyed by the literal string "fingerprints[0]"
// (which left the real list absent for every reader that walks it, e.g. the
// fusion promoter's file.fingerprints lookup).
// maxFieldMapListIndex caps the list element a field-map destination may name.
// Profiles are repo-authored config — this is not an attacker surface — but the
// setter nil-pads the list up to the named index, so a profile typo like
// `fingerprints[999999999]` would allocate a billion-slot slice on the first
// mapped event. Real profiles use [0]; 64 is generous headroom. A destination
// past the cap writes nothing, same contract as a malformed segment.
const maxFieldMapListIndex = 64

func setNestedField(m map[string]interface{}, path string, val interface{}) {
	// Validate every segment before mutating anything: a destination that
	// names an over-cap index anywhere in the path writes nothing at all —
	// not even empty ancestor maps on the way down.
	for _, segment := range strings.Split(path, ".") {
		if _, index, indexed := splitPathSegment(segment); indexed && index > maxFieldMapListIndex {
			return
		}
	}
	parts := strings.SplitN(path, ".", 2)
	key, index, indexed := splitPathSegment(parts[0])

	if indexed {
		list, _ := m[key].([]interface{})
		for len(list) <= index {
			list = append(list, nil)
		}
		if len(parts) == 1 {
			list[index] = val
		} else {
			child, ok := list[index].(map[string]interface{})
			if !ok {
				child = map[string]interface{}{}
			}
			setNestedField(child, parts[1], val)
			list[index] = child
		}
		m[key] = list
		return
	}

	if len(parts) == 1 {
		m[key] = val
		return
	}
	nested, ok := m[key].(map[string]interface{})
	if !ok {
		nested = make(map[string]interface{})
		m[key] = nested
	}
	setNestedField(nested, parts[1], val)
}

// _indexedPathSegment matches a dotted-path segment of the form `name[index]`,
// e.g. "fingerprints[0]" — a key naming a list plus the element index into it.
var _indexedPathSegment = regexp.MustCompile(`^(.+)\[(\d+)\]$`)

// splitPathSegment separates one dotted-path segment into its map key and,
// when the segment ends in `[N]`, the list index to descend into. ok is false
// for an ordinary key, so plain paths keep their existing scalar behaviour.
func splitPathSegment(segment string) (key string, index int, ok bool) {
	matches := _indexedPathSegment.FindStringSubmatch(segment)
	if matches == nil {
		return segment, 0, false
	}
	idx, err := strconv.Atoi(matches[2])
	if err != nil {
		return segment, 0, false
	}
	return matches[1], idx, true
}

// firstIdentityString returns the first non-empty string among the given dotted
// payload paths, in the order given, and whether one was found.
//
// The string requirement is the point. An identity destination — actor.user.name,
// device.name, src_endpoint.ip — is a scalar the entity extractor turns into a
// pivotable chip and the correlator folds into {tenant}:{entity}:{tactic}.
// Several connectors pass the vendor's nested actor object through under the
// same key a scalar would use, and writing that object into the slot produces
// an entity that renders as a map and correlates as garbage. Skipping it lets
// the next path in the list — the scalar one underneath — resolve instead.
func firstIdentityString(payload map[string]interface{}, paths []string) (string, bool) {
	for _, p := range paths {
		if s, ok := getNestedField(payload, p).(string); ok {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				return trimmed, true
			}
		}
	}
	return "", false
}

// firstString returns the first non-empty string value among the given payload
// keys, or "" if none are present.
func firstString(payload map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if v, ok := payload[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

// generateEventID creates a deterministic, replay-stable event ID for
// deduplication (#529).
//
// It is derived from the connector instance + tenant + a STABLE vendor
// identifier (external_id / event_id / id / _cd, in priority order) so
// re-ingesting the same event — overlapping poll windows, backfills, restarts —
// always yields the same canonical ID. ReceivedAt is deliberately excluded from
// this path; it is set per poll and previously made the ID change on every
// poll. When no stable vendor ID exists we fall back to the event time plus a
// content hash of the payload, so a byte-identical replay still collapses to
// one ID while two same-timestamp events with different content stay distinct.
func generateEventID(raw *RawEvent) string {
	base := fmt.Sprintf("%s:%s", raw.ConnectorID, raw.TenantID)
	for _, field := range []string{"external_id", "event_id", "id", "_cd"} {
		if v, ok := raw.Payload[field].(string); ok && v != "" {
			return uuid.NewSHA1(uuid.NameSpaceOID, []byte(base+":"+field+"="+v)).String()
		}
	}
	key := base
	if t := firstString(raw.Payload, "time", "created_at", "timestamp"); t != "" {
		key += ":t=" + t
	} else {
		key += ":r=" + raw.ReceivedAt
	}
	// json.Marshal sorts map keys, so the same payload always hashes to the
	// same content string — the hash is deterministic across replays.
	if rawBytes, err := json.Marshal(raw.Payload); err == nil {
		key += ":c=" + string(rawBytes)
	}
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte(key)).String()
}
