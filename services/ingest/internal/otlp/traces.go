package otlp

// OTLP traces, read for what AI agents do.
//
//	POST /v1/traces   Content-Type: application/x-protobuf
//	POST /v1/traces   Content-Type: application/json
//
// Agent frameworks report their work as OpenTelemetry spans named by the
// GenAI semantic conventions: an `invoke_agent` span per agent run, an
// `execute_tool` span per tool call, a `chat` span per model call. That is
// the same question the AI runtime SDK answers (which agent invoked which
// tool or model, for whom, with what outcome and token cost), so each GenAI
// span is projected onto the `ai-runtime` template rather than a template of
// its own. The fusion AI-estate recorder and the agent detections then read
// one shape whichever way the telemetry arrived.
//
// Only spans carrying a `gen_ai.*` attribute or a GenAI operation name are
// projected. Every other span in the batch is ordinary application tracing,
// which this product does not store, and it is counted as skipped rather
// than rejected: a rejection tells the collector it sent something wrong.
//
// The conventions are still at Development stability (they moved to their own
// repository, semantic-conventions-genai, in June 2026), so both the current
// attribute names and the earlier ones (`gen_ai.system`,
// `gen_ai.usage.prompt_tokens`) are read.
//
// The tenant comes from the ingest token exactly as on /v1/logs, and the
// token must be minted for the ai-runtime template.

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/beenuar/aisoc/services/ingest/internal/inbox"
	"github.com/beenuar/aisoc/services/ingest/internal/normalizer"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/rs/zerolog/log"
	coltrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// TracesTemplateID is the template a token must be minted with to post spans.
const TracesTemplateID = "ai-runtime"

var (
	otlpSpans = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "aisoc_ingest_otlp_genai_spans_total",
		Help: "OTLP GenAI spans projected onto the ai-runtime template.",
	}, []string{"operation"})
	otlpSpansSkipped = promauto.NewCounter(prometheus.CounterOpts{
		Name: "aisoc_ingest_otlp_spans_skipped_total",
		Help: "OTLP spans that carried no GenAI attributes and were not stored.",
	})
)

// genAIOperations are the span operations the GenAI conventions define.
var genAIOperations = map[string]bool{
	"invoke_agent":     true,
	"create_agent":     true,
	"execute_tool":     true,
	"chat":             true,
	"text_completion":  true,
	"generate_content": true,
	"embeddings":       true,
	"plan":             true,
	"invoke_workflow":  true,
}

// ServeTraces handles POST /v1/traces.
func (r *Receiver) ServeTraces(w http.ResponseWriter, req *http.Request) {
	enc, err := encodingOf(req.Header.Get("Content-Type"))
	if err != nil {
		r.refuseTraces(w, encodingProtobuf, http.StatusUnsupportedMediaType, "unsupported_media_type", err.Error())
		return
	}
	token := bearerToken(req)
	if token == "" {
		r.refuseTraces(w, enc, http.StatusUnauthorized, "no_token",
			"no ingest token; set OTEL_EXPORTER_OTLP_HEADERS=\"Authorization=Bearer <token>\" with a token minted for the "+TracesTemplateID+" template")
		return
	}
	body, err := readBody(req)
	if err != nil {
		r.refuseTraces(w, enc, http.StatusBadRequest, "unreadable_body", err.Error())
		return
	}
	if len(body) == 0 && enc == encodingJSON {
		r.refuseTraces(w, enc, http.StatusBadRequest, "unreadable_body", "empty body; OTLP/JSON needs at least {}")
		return
	}

	export := &coltrace.ExportTraceServiceRequest{}
	switch enc {
	case encodingJSON:
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, export); err != nil {
			r.refuseTraces(w, enc, http.StatusBadRequest, "undecodable", "the body is not an OTLP ExportTraceServiceRequest in JSON: "+err.Error())
			return
		}
	default:
		if err := proto.Unmarshal(body, export); err != nil {
			r.refuseTraces(w, enc, http.StatusBadRequest, "undecodable", "the body is not an OTLP ExportTraceServiceRequest in protobuf: "+err.Error())
			return
		}
	}

	tok, err := r.tokens.Resolve(req.Context(), token)
	if err != nil {
		r.refuseTraces(w, enc, http.StatusUnauthorized, "bad_token", "the presented ingest token is not valid")
		return
	}
	if tok.TemplateID != TracesTemplateID {
		r.refuseTraces(w, enc, http.StatusForbidden, "wrong_template",
			fmt.Sprintf("this token was minted with template %q; /v1/traces needs one minted with %q", tok.TemplateID, TracesTemplateID))
		return
	}
	tmpl, err := r.templates.Get(TracesTemplateID)
	if err != nil {
		r.refuseTraces(w, enc, http.StatusServiceUnavailable, "no_template", "this build has no "+TracesTemplateID+" template, so spans cannot be normalised")
		return
	}

	events, skipped := projectSpans(export, tok, tmpl)
	if skipped > 0 {
		otlpSpansSkipped.Add(float64(skipped))
	}
	if len(events) == 0 {
		r.writeTraceSuccess(w, enc)
		return
	}
	if err := r.pub.PublishBatch(req.Context(), events); err != nil {
		r.note(0, uint64(len(events)), err.Error())
		otlpRejected.WithLabelValues("publish_error").Add(float64(len(events)))
		log.Error().Err(err).Int("spans", len(events)).Msg("otlp: publishing spans failed; answering 503 so the collector retries")
		w.Header().Set("Retry-After", "5")
		r.refuseTraces(w, enc, http.StatusServiceUnavailable, "publish_error", "the event bus is unreachable; retry")
		return
	}
	r.note(uint64(len(events)), 0, "")
	r.writeTraceSuccess(w, enc)
}

// projectSpans turns the GenAI spans in an export into ai-runtime events and
// counts the rest.
func projectSpans(export *coltrace.ExportTraceServiceRequest, tok *inbox.Token, tmpl *inbox.Template) ([]*normalizer.NormalizedEvent, uint64) {
	receivedAt := time.Now().UTC().Format(time.RFC3339Nano)
	tenantID := tok.TenantID.String()
	var (
		events  []*normalizer.NormalizedEvent
		skipped uint64
	)
	for _, rs := range export.GetResourceSpans() {
		resourceAttrs := attributesToMap(rs.GetResource().GetAttributes())
		for _, ss := range rs.GetScopeSpans() {
			for _, span := range ss.GetSpans() {
				payload, ok := genAISpanPayload(span, resourceAttrs)
				if !ok {
					skipped++
					continue
				}
				ocsf := tmpl.Apply(payload, tenantID, "otlp:traces", receivedAt)
				// The template has no raw field; the vendor payload is
				// carried the way connectors carry it, as a JSON string.
				if raw, ok := payload["raw"].(string); ok {
					ocsf["raw_data"] = raw
				}
				events = append(events, &normalizer.NormalizedEvent{
					ID:                   uuid.NewString(),
					ConnectorID:          "otlp:traces",
					TenantID:             tenantID,
					OcsfEvent:            ocsf,
					NormalizationVersion: "otlp-genai-traces/1.0",
				})
				otlpSpans.WithLabelValues(stringOf(payload["operation"])).Inc()
			}
		}
	}
	return events, skipped
}

// genAISpanPayload maps one span onto the ai-runtime template's input keys,
// or reports that the span is not a GenAI span.
func genAISpanPayload(span *tracepb.Span, resourceAttrs map[string]any) (map[string]any, bool) {
	if span == nil {
		return nil, false
	}
	attrs := attributesToMap(span.GetAttributes())
	operation := stringOf(attrs["gen_ai.operation.name"])
	if operation == "" {
		// A span named for its operation ("execute_tool get_weather") with
		// the attribute missing is still a GenAI span.
		operation = strings.SplitN(span.GetName(), " ", 2)[0]
		if !genAIOperations[operation] {
			operation = ""
		}
	}
	if operation == "" && !hasGenAIAttribute(attrs) {
		return nil, false
	}

	first := func(keys ...string) string {
		for _, k := range keys {
			if v := stringOf(attrs[k]); v != "" {
				return v
			}
			if v := stringOf(resourceAttrs[k]); v != "" {
				return v
			}
		}
		return ""
	}

	payload := map[string]any{}
	set := func(key, value string) {
		if value != "" {
			payload[key] = value
		}
	}
	agentName := first("gen_ai.agent.name", "service.name")
	set("agent_id", first("gen_ai.agent.id", "gen_ai.agent.name", "service.name"))
	set("agent_name", agentName)
	set("on_behalf_of", first("enduser.id", "user.id", "gen_ai.user.id"))
	set("session_id", first("gen_ai.conversation.id", "session.id", "mcp.session.id"))
	tool := first("gen_ai.tool.name")
	if tool == "" {
		tool = operation
	}
	set("tool_name", tool)
	set("operation", operation)
	set("model", first("gen_ai.response.model", "gen_ai.request.model"))
	set("provider", first("gen_ai.provider.name", "gen_ai.system"))
	set("server_name", first("mcp.server.name", "server.address"))
	set("resource", first("gen_ai.data_source.id", "db.collection.name", "url.full"))
	set("hostname", first("host.name"))
	set("source_ip", first("client.address", "source.address"))

	if n, ok := intOf(attrs, "gen_ai.usage.input_tokens", "gen_ai.usage.prompt_tokens"); ok {
		payload["prompt_tokens"] = n
	}
	if n, ok := intOf(attrs, "gen_ai.usage.output_tokens", "gen_ai.usage.completion_tokens"); ok {
		payload["completion_tokens"] = n
	}
	if start, end := span.GetStartTimeUnixNano(), span.GetEndTimeUnixNano(); start > 0 && end >= start {
		payload["latency_ms"] = int64((end - start) / uint64(time.Millisecond))
	}
	if ts := span.GetStartTimeUnixNano(); ts > 0 {
		payload["timestamp"] = time.Unix(0, int64(ts)).UTC().Format(time.RFC3339Nano)
	}

	outcome, severity := "ok", "info"
	if span.GetStatus().GetCode() == tracepb.Status_STATUS_CODE_ERROR {
		outcome, severity = "error", "low"
		set("status_code", first("error.type"))
		if msg := span.GetStatus().GetMessage(); msg != "" {
			payload["status_message"] = msg
		}
	}
	payload["outcome"] = outcome
	payload["severity"] = severity

	if id := span.GetTraceId(); len(id) > 0 {
		payload["trace_id"] = hex.EncodeToString(id)
	}
	if id := span.GetSpanId(); len(id) > 0 {
		payload["span_id"] = hex.EncodeToString(id)
	}
	if id := span.GetParentSpanId(); len(id) > 0 {
		payload["parent_span_id"] = hex.EncodeToString(id)
	}
	payload["span_name"] = span.GetName()

	// The projected keys and every span and resource attribute travel in
	// raw_data (set by projectSpans), so UEBA and the detection engine read
	// the agent's fields flat, and a rule can clause on a convention
	// attribute this mapping does not lift.
	attributes := map[string]any{}
	for k, v := range resourceAttrs {
		assign(attributes, k, v)
	}
	for k, v := range attrs {
		assign(attributes, k, v)
	}
	raw := make(map[string]any, len(payload)+1)
	for k, v := range payload {
		raw[k] = v
	}
	raw["attributes"] = attributes
	if encoded, err := json.Marshal(raw); err == nil {
		payload["raw"] = string(encoded)
	}
	return payload, true
}

func hasGenAIAttribute(attrs map[string]any) bool {
	for k := range attrs {
		if strings.HasPrefix(k, "gen_ai.") || strings.HasPrefix(k, "mcp.") {
			return true
		}
	}
	return false
}

func stringOf(v any) string {
	switch got := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(got)
	default:
		return strings.TrimSpace(fmt.Sprintf("%v", got))
	}
}

func intOf(attrs map[string]any, keys ...string) (int64, bool) {
	for _, k := range keys {
		switch got := attrs[k].(type) {
		case int64:
			return got, true
		case float64:
			return int64(got), true
		case string:
			var n int64
			if _, err := fmt.Sscan(got, &n); err == nil {
				return n, true
			}
		}
	}
	return 0, false
}

func (r *Receiver) writeTraceSuccess(w http.ResponseWriter, enc encoding) {
	r.writeTraceProto(w, enc, http.StatusOK, &coltrace.ExportTraceServiceResponse{})
}

func (r *Receiver) refuseTraces(w http.ResponseWriter, enc encoding, status int, reason, message string) {
	otlpRejected.WithLabelValues(reason).Inc()
	r.note(0, 0, message)
	resp := &coltrace.ExportTraceServiceResponse{
		PartialSuccess: &coltrace.ExportTracePartialSuccess{ErrorMessage: message},
	}
	r.writeTraceProto(w, enc, status, resp)
}

func (r *Receiver) writeTraceProto(w http.ResponseWriter, enc encoding, status int, resp *coltrace.ExportTraceServiceResponse) {
	var (
		body []byte
		err  error
	)
	if enc == encodingJSON {
		w.Header().Set("Content-Type", "application/json")
		body, err = protojson.Marshal(resp)
	} else {
		w.Header().Set("Content-Type", "application/x-protobuf")
		body, err = proto.Marshal(resp)
	}
	if err != nil {
		log.Error().Err(err).Msg("otlp: encoding the trace response failed")
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.WriteHeader(status)
	if _, err := w.Write(body); err != nil {
		log.Debug().Err(err).Msg("otlp: the client went away before the response was written")
	}
}
