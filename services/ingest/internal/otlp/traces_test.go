package otlp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/beenuar/aisoc/services/ingest/internal/inbox"
	coltrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// The real embedded registry, so the ai-runtime template under test is the
// one the binary ships.
func traceHarness(t *testing.T, template string) (*Receiver, *fakePublisher) {
	t.Helper()
	reg := inbox.NewRegistry()
	if err := reg.LoadEmbedded(); err != nil {
		t.Fatalf("embedded templates: %v", err)
	}
	tokens := &fakeTokens{tok: &inbox.Token{Token: testToken, TenantID: testTenant, TemplateID: template}}
	pub := &fakePublisher{}
	r, err := New(tokens, reg, pub)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return r, pub
}

func strAttr(k, v string) *commonpb.KeyValue {
	return &commonpb.KeyValue{Key: k, Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: v}}}
}

func intAttr(k string, v int64) *commonpb.KeyValue {
	return &commonpb.KeyValue{Key: k, Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: v}}}
}

func exportWith(spans ...*tracepb.Span) *coltrace.ExportTraceServiceRequest {
	return &coltrace.ExportTraceServiceRequest{ResourceSpans: []*tracepb.ResourceSpans{{
		Resource:   &resourcepb.Resource{Attributes: []*commonpb.KeyValue{strAttr("service.name", "billing-agent"), strAttr("host.name", "agent-host-7")}},
		ScopeSpans: []*tracepb.ScopeSpans{{Spans: spans}},
	}}}
}

func toolSpan() *tracepb.Span {
	return &tracepb.Span{
		TraceId:           bytes.Repeat([]byte{0xab}, 16),
		SpanId:            bytes.Repeat([]byte{0xcd}, 8),
		Name:              "execute_tool read_file",
		StartTimeUnixNano: 1_766_300_000_000_000_000,
		EndTimeUnixNano:   1_766_300_000_250_000_000,
		Attributes: []*commonpb.KeyValue{
			strAttr("gen_ai.operation.name", "execute_tool"),
			strAttr("gen_ai.tool.name", "read_file"),
			strAttr("gen_ai.agent.name", "billing-agent"),
			strAttr("gen_ai.request.model", "gpt-4o-mini"),
			strAttr("gen_ai.provider.name", "openai"),
			strAttr("gen_ai.conversation.id", "conv-42"),
			intAttr("gen_ai.usage.input_tokens", 812),
			intAttr("gen_ai.usage.output_tokens", 64),
			strAttr("enduser.id", "alice@example.com"),
		},
	}
}

func postTraces(t *testing.T, r *Receiver, contentType string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/traces", bytes.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Authorization", "Bearer "+testToken)
	rec := httptest.NewRecorder()
	r.ServeTraces(rec, req)
	return rec
}

func TestAGenAIToolSpanBecomesAnAIRuntimeEvent(t *testing.T) {
	r, pub := traceHarness(t, TracesTemplateID)
	body, err := proto.Marshal(exportWith(toolSpan()))
	if err != nil {
		t.Fatal(err)
	}
	rec := postTraces(t, r, "application/x-protobuf", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	if len(pub.published) != 1 {
		t.Fatalf("published %d events, want 1", len(pub.published))
	}
	ev := pub.published[0]
	if ev.TenantID != testTenant.String() {
		t.Fatalf("tenant %q came from somewhere other than the token", ev.TenantID)
	}
	raw, _ := json.Marshal(ev.OcsfEvent)
	got := string(raw)
	for _, want := range []string{`"read_file"`, `"billing-agent"`, `"gpt-4o-mini"`, `"alice@example.com"`, `"conv-42"`, `"agent-host-7"`, `"ai-runtime"`} {
		if !bytes.Contains(raw, []byte(want)) {
			t.Errorf("projected event lacks %s: %s", want, got)
		}
	}
	rawData, ok := ev.OcsfEvent["raw_data"].(string)
	if !ok {
		t.Fatalf("no raw_data string on the event: %s", got)
	}
	var carried map[string]any
	if err := json.Unmarshal([]byte(rawData), &carried); err != nil {
		t.Fatalf("raw_data is not JSON: %v", err)
	}
	if carried["agent_id"] != "billing-agent" || carried["tool_name"] != "read_file" {
		t.Fatalf("raw_data lacks the projected agent fields UEBA reads: %v", carried)
	}
	if _, ok := carried["attributes"].(map[string]any); !ok {
		t.Fatalf("raw_data lacks the span attributes: %v", carried)
	}
}

func TestOrdinarySpansAreSkippedNotRejected(t *testing.T) {
	r, pub := traceHarness(t, TracesTemplateID)
	plain := &tracepb.Span{Name: "GET /healthz", Attributes: []*commonpb.KeyValue{strAttr("http.request.method", "GET")}}
	body, _ := proto.Marshal(exportWith(plain, toolSpan()))
	rec := postTraces(t, r, "application/x-protobuf", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	resp := &coltrace.ExportTraceServiceResponse{}
	if err := proto.Unmarshal(rec.Body.Bytes(), resp); err != nil {
		t.Fatal(err)
	}
	if resp.GetPartialSuccess().GetRejectedSpans() != 0 {
		t.Fatalf("an ordinary span was reported as rejected: %v", resp.GetPartialSuccess())
	}
	if len(pub.published) != 1 {
		t.Fatalf("published %d, want only the GenAI span", len(pub.published))
	}
}

func TestASpanNamedForItsOperationCountsWithoutTheAttribute(t *testing.T) {
	r, pub := traceHarness(t, TracesTemplateID)
	span := &tracepb.Span{Name: "invoke_agent triage", Attributes: []*commonpb.KeyValue{strAttr("service.version", "1")}}
	body, _ := proto.Marshal(exportWith(span))
	if rec := postTraces(t, r, "application/x-protobuf", body); rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	if len(pub.published) != 1 {
		t.Fatalf("published %d, want 1", len(pub.published))
	}
}

func TestJSONEncodingIsAccepted(t *testing.T) {
	r, pub := traceHarness(t, TracesTemplateID)
	body, err := protojson.Marshal(exportWith(toolSpan()))
	if err != nil {
		t.Fatal(err)
	}
	if rec := postTraces(t, r, "application/json", body); rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	if len(pub.published) != 1 {
		t.Fatalf("published %d, want 1", len(pub.published))
	}
}

func TestATokenForAnotherTemplateIsRefused(t *testing.T) {
	r, pub := traceHarness(t, TemplateID)
	body, _ := proto.Marshal(exportWith(toolSpan()))
	if rec := postTraces(t, r, "application/x-protobuf", body); rec.Code != http.StatusForbidden {
		t.Fatalf("status %d, want 403", rec.Code)
	}
	if len(pub.published) != 0 {
		t.Fatal("a refused request published events")
	}
}

func TestAPublishFailureIs503SoTheCollectorRetries(t *testing.T) {
	r, pub := traceHarness(t, TracesTemplateID)
	pub.err = http.ErrHandlerTimeout
	body, _ := proto.Marshal(exportWith(toolSpan()))
	rec := postTraces(t, r, "application/x-protobuf", body)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("status %d retry-after %q, want 503 with Retry-After", rec.Code, rec.Header().Get("Retry-After"))
	}
}

func TestAFailedSpanCarriesTheErrorOutcome(t *testing.T) {
	payload, ok := genAISpanPayload(&tracepb.Span{
		Name:       "execute_tool delete_records",
		Status:     &tracepb.Status{Code: tracepb.Status_STATUS_CODE_ERROR, Message: "permission denied"},
		Attributes: []*commonpb.KeyValue{strAttr("gen_ai.tool.name", "delete_records"), strAttr("error.type", "PermissionError")},
	}, nil)
	if !ok {
		t.Fatal("a GenAI span was not recognised")
	}
	if payload["outcome"] != "error" || payload["status_code"] != "PermissionError" {
		t.Fatalf("payload %v", payload)
	}
}

func TestOlderAttributeNamesAreStillRead(t *testing.T) {
	payload, ok := genAISpanPayload(&tracepb.Span{
		Name: "chat gpt-4",
		Attributes: []*commonpb.KeyValue{
			strAttr("gen_ai.system", "openai"),
			intAttr("gen_ai.usage.prompt_tokens", 10),
			intAttr("gen_ai.usage.completion_tokens", 3),
		},
	}, nil)
	if !ok || payload["provider"] != "openai" || payload["prompt_tokens"] != int64(10) || payload["completion_tokens"] != int64(3) {
		t.Fatalf("ok=%v payload=%v", ok, payload)
	}
}
