// Copyright (c) 2026, WSO2 LLC. (https://www.wso2.com).
//
// WSO2 LLC. licenses this file to you under the Apache License,
// Version 2.0 (the "License"); you may not use this file except
// in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

package telemetry

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func attrs(s sdktrace.ReadOnlySpan) map[string]any {
	m := map[string]any{}
	for _, kv := range s.Attributes() {
		m[string(kv.Key)] = kv.Value.AsInterface()
	}
	return m
}

func record(content bool) (*Tracer, *tracetest.SpanRecorder) {
	rec := tracetest.NewSpanRecorder()
	return NewWithProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec)), content), rec
}

// TestObserverContract checks the attributes the Agent Manager observer uses
// to classify spans (agent-manager-observer/opensearch/process.go and
// cmd/gen-contract/contract.go).
func TestObserverContract(t *testing.T) {
	tr, rec := record(true)
	ctx, turn := tr.StartTurn(context.Background(), "sess1", "alice", "guarded", "why is it blank?")

	lctx, llm := tr.StartLLM(ctx, "gpt-4o-mini", []Message{{Role: "user", Content: "why is it blank?"}})
	_ = lctx
	llm.End("gpt-4o-mini-2024", 120, 30, &Message{Role: "assistant",
		ToolCalls: []ToolCall{{ID: "c1", Name: "click", Arguments: `{"uid":"1_7","intent":"open docs"}`}}}, nil)

	_, ok := tr.StartAction(ctx, "act1", "click", "open docs", map[string]any{"uid": "1_7"})
	ok.Decided("allow", "allow-low-medium-guarded", "low", `link "Docs"`)
	ok.End(StatusSuccess, "clicked", nil)

	_, denied := tr.StartAction(ctx, "act2", "navigate", "check metadata", map[string]any{"url": "http://169.254.169.254/"})
	denied.Decided("deny", "hard-private-ip", "", "")
	denied.End(StatusDenied, "DENIED", nil)

	turn.End("report", nil)

	spans := rec.Ended()
	if len(spans) != 4 {
		t.Fatalf("got %d spans", len(spans))
	}
	byName := map[string]sdktrace.ReadOnlySpan{}
	for _, s := range spans {
		byName[s.Name()] = s
	}

	root := byName["invoke_agent chrome-debug-agent"]
	ra := attrs(root)
	if ra["traceloop.span.kind"] != "agent" || ra["gen_ai.conversation.id"] != "sess1" || ra["gen_ai.agent.name"] != agentName {
		t.Errorf("root span attributes: %v", ra)
	}

	la := attrs(byName["chat gpt-4o-mini"])
	for _, k := range []string{"gen_ai.operation.name", "gen_ai.request.model", "gen_ai.usage.input_tokens", "gen_ai.usage.output_tokens"} {
		if _, ok := la[k]; !ok {
			t.Errorf("llm span is missing required %s", k)
		}
	}
	if la["traceloop.span.kind"] != "llm" || la["gen_ai.usage.input_tokens"] != int64(120) {
		t.Errorf("llm span attributes: %v", la)
	}
	var out []map[string]any
	if err := json.Unmarshal([]byte(la["gen_ai.output.messages"].(string)), &out); err != nil {
		t.Fatalf("output messages are not valid JSON: %v", err)
	}
	part := out[0]["parts"].([]any)[0].(map[string]any)
	if part["type"] != "tool_call" || part["name"] != "click" {
		t.Errorf("tool call part: %v", part)
	}

	ta := attrs(byName["execute_tool click"])
	if ta["traceloop.span.kind"] != "tool" || ta["traceloop.entity.name"] != "click" || ta["tool.status"] != "success" ||
		ta["action_id"] != "act1" || ta["governance.rule_id"] != "allow-low-medium-guarded" {
		t.Errorf("tool span attributes: %v", ta)
	}
	if !strings.Contains(ta["traceloop.entity.input"].(string), `"inputs"`) {
		t.Errorf("tool input should use the inputs envelope: %v", ta["traceloop.entity.input"])
	}

	da := attrs(byName["execute_tool navigate"])
	if da["tool.status"] != "denied" || da["governance.decision"] != "deny" {
		t.Errorf("denied tool span: %v", da)
	}
	if byName["execute_tool navigate"].Status().Code.String() == "Error" {
		t.Error("a policy denial is not an agent error")
	}

	// All spans share one trace, with the turn as parent.
	for _, s := range spans {
		if s.SpanContext().TraceID() != root.SpanContext().TraceID() {
			t.Error("spans are in different traces")
		}
		if s != root && s.Parent().SpanID() != root.SpanContext().SpanID() {
			t.Errorf("%s is not a child of the turn", s.Name())
		}
	}
}

func TestTraceContentOff(t *testing.T) {
	tr, rec := record(false)
	ctx, turn := tr.StartTurn(context.Background(), "s", "u", "guarded", "secret question")
	_, llm := tr.StartLLM(ctx, "m", []Message{{Role: "user", Content: "secret question"}})
	llm.End("", 1, 1, &Message{Role: "assistant", Content: "secret answer"}, nil)
	_, a := tr.StartAction(ctx, "a", "take_snapshot", "look at the page", nil)
	a.End(StatusSuccess, "page text with personal data", nil)
	turn.End("secret answer", nil)

	for _, s := range rec.Ended() {
		for k, v := range attrs(s) {
			if str, ok := v.(string); ok && strings.Contains(str, "secret") || strings.Contains(str, "personal") {
				t.Errorf("%s leaked content in %s", s.Name(), k)
			}
		}
	}
	// The agent's stated intent is kept: it is not page content.
	for _, s := range rec.Ended() {
		if s.Name() == "execute_tool take_snapshot" && attrs(s)["governance.intent"] != "look at the page" {
			t.Error("intent should be recorded even with content off")
		}
	}
}

func TestMessagesStayValidJSONWhenLarge(t *testing.T) {
	var msgs []Message
	for i := 0; i < 40; i++ {
		msgs = append(msgs, Message{Role: "tool", Content: strings.Repeat("x", 5000)})
	}
	enc := encodeMessages(msgs)
	if len(enc) > maxAttrSize {
		t.Fatalf("encoded %d bytes, limit %d", len(enc), maxAttrSize)
	}
	var v []any
	if err := json.Unmarshal([]byte(enc), &v); err != nil || len(v) == 0 {
		t.Fatalf("not valid JSON or empty: %v", err)
	}
}

func TestExportToAMPEndpoint(t *testing.T) {
	var mu sync.Mutex
	var gotPath, gotKey string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		gotPath, gotKey = r.URL.Path, r.Header.Get("x-amp-api-key")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	shutdown, enabled, err := Setup(context.Background(), Config{Endpoint: srv.URL + "/", APIKey: "k123", ServiceName: "t"})
	if err != nil || !enabled {
		t.Fatalf("setup: %v %v", enabled, err)
	}
	_, turn := New(true).StartTurn(context.Background(), "s", "u", "guarded", "hi")
	turn.End("ok", nil)
	if err := shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotPath != "/v1/traces" || gotKey != "k123" {
		t.Fatalf("exported to %q with key %q", gotPath, gotKey)
	}
}

func TestSetupNeedsKey(t *testing.T) {
	if _, _, err := Setup(context.Background(), Config{Endpoint: "http://x"}); err == nil {
		t.Fatal("endpoint without key must fail")
	}
	if _, enabled, err := Setup(context.Background(), Config{}); err != nil || enabled {
		t.Fatal("no endpoint means tracing off, not an error")
	}
	if TracesURL("https://gw/otel/v1/traces") != "https://gw/otel/v1/traces" || TracesURL("https://gw/otel") != "https://gw/otel/v1/traces" {
		t.Fatal("TracesURL")
	}
}
