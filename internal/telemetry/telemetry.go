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

// Package telemetry exports OpenTelemetry traces to Agent Manager.
//
// Agent Manager's automatic instrumentation is Python-only, so this agent
// creates its spans by hand, using the attributes the Agent Manager observer
// reads to classify them:
//
//   - chat turn: traceloop.span.kind=agent, gen_ai.agent.name,
//     gen_ai.conversation.id, gen_ai.input/output.messages
//   - model call: traceloop.span.kind=llm, gen_ai.operation.name=chat,
//     gen_ai.request.model, gen_ai.usage.input_tokens/output_tokens (required)
//   - browser action: traceloop.span.kind=tool, traceloop.entity.name,
//     traceloop.entity.input/output, tool.status, plus governance.* attributes
//
// Spans go over OTLP/HTTP to AMP_OTEL_ENDPOINT + /v1/traces with the
// x-amp-api-key header, as in the .NET sample. Every action span carries the
// ledger's action_id, linking the trace to the audit record.
package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

const (
	agentName   = "chrome-debug-agent"
	tracesPath  = "/v1/traces"
	maxAttrSize = 16 << 10 // keep large page output out of span attributes
)

// Config controls trace export.
type Config struct {
	Endpoint     string // AMP_OTEL_ENDPOINT; empty disables export
	APIKey       string // AMP_AGENT_API_KEY
	ServiceName  string // OTEL_SERVICE_NAME
	Version      string
	TraceContent bool // AMP_TRACE_CONTENT; false keeps prompts and page text out of spans
}

// FromEnv reads the variables Agent Manager injects.
func FromEnv(version string) Config {
	name := strings.TrimSpace(os.Getenv("OTEL_SERVICE_NAME"))
	if name == "" {
		name = agentName
	}
	return Config{
		Endpoint:     strings.TrimSpace(os.Getenv("AMP_OTEL_ENDPOINT")),
		APIKey:       strings.TrimSpace(os.Getenv("AMP_AGENT_API_KEY")),
		ServiceName:  name,
		Version:      version,
		TraceContent: !strings.EqualFold(strings.TrimSpace(os.Getenv("AMP_TRACE_CONTENT")), "false"),
	}
}

// TracesURL appends the OTLP traces path to the endpoint, unless it is
// already there.
func TracesURL(endpoint string) string {
	e := strings.TrimRight(endpoint, "/")
	if strings.HasSuffix(e, tracesPath) {
		return e
	}
	return e + tracesPath
}

// Setup installs the global tracer provider. With no endpoint, tracing is
// off (local development) and the returned shutdown does nothing.
func Setup(ctx context.Context, cfg Config) (shutdown func(context.Context) error, enabled bool, err error) {
	noop := func(context.Context) error { return nil }
	if cfg.Endpoint == "" {
		return noop, false, nil
	}
	if cfg.APIKey == "" {
		return noop, false, errors.New("AMP_OTEL_ENDPOINT is set but AMP_AGENT_API_KEY is not")
	}
	exp, err := otlptracehttp.New(ctx,
		otlptracehttp.WithEndpointURL(TracesURL(cfg.Endpoint)),
		otlptracehttp.WithHeaders(map[string]string{"x-amp-api-key": cfg.APIKey}),
	)
	if err != nil {
		return noop, false, fmt.Errorf("otlp exporter: %w", err)
	}
	// Schemaless, so the merge never conflicts with the SDK default
	// resource's schema version.
	res, err := resource.Merge(resource.Default(), resource.NewSchemaless(
		attribute.String("service.name", cfg.ServiceName), attribute.String("service.version", cfg.Version)))
	if err != nil {
		return noop, false, err
	}
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exp),
		sdktrace.WithResource(res),
		// Always record: the agent's spans must not be dropped because an
		// incoming request carried no sampled parent.
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
	)
	otel.SetTracerProvider(tp)
	return tp.Shutdown, true, nil
}

// Tracer creates the agent's spans.
type Tracer struct {
	t       trace.Tracer
	content bool
}

// New returns a Tracer on the global provider. content mirrors
// AMP_TRACE_CONTENT.
func New(content bool) *Tracer {
	return &Tracer{t: otel.Tracer(agentName), content: content}
}

// NewWithProvider returns a Tracer on a specific provider (tests).
func NewWithProvider(tp trace.TracerProvider, content bool) *Tracer {
	return &Tracer{t: tp.Tracer(agentName), content: content}
}

// Turn is the span for one chat turn.
type Turn struct {
	span trace.Span
	tr   *Tracer
}

// StartTurn starts the root span of a chat turn.
func (tr *Tracer) StartTurn(ctx context.Context, sessionID, user, mode, message string) (context.Context, *Turn) {
	ctx, span := tr.t.Start(ctx, "invoke_agent "+agentName, trace.WithSpanKind(trace.SpanKindServer))
	span.SetAttributes(
		attribute.String("traceloop.span.kind", "agent"),
		attribute.String("traceloop.entity.name", agentName),
		attribute.String("gen_ai.operation.name", "invoke_agent"),
		attribute.String("gen_ai.agent.name", agentName),
		attribute.String("gen_ai.conversation.id", sessionID),
		attribute.String("session.id", sessionID),
		attribute.String("enduser.id", user),
		attribute.String("governance.mode", mode),
	)
	if tr.content {
		span.SetAttributes(attribute.String("gen_ai.input.messages", messages("user", message)))
	}
	return ctx, &Turn{span: span, tr: tr}
}

// End finishes the turn with the agent's reply or an error.
func (t *Turn) End(reply string, err error) {
	if err != nil {
		t.span.RecordError(err)
		t.span.SetStatus(codes.Error, err.Error())
	} else {
		t.span.SetStatus(codes.Ok, "")
		if t.tr.content {
			t.span.SetAttributes(attribute.String("gen_ai.output.messages", messages("assistant", reply)))
		}
	}
	t.span.End()
}

// LLM is the span for one model call.
type LLM struct {
	span trace.Span
	tr   *Tracer
}

// Message is the subset of a chat message the tracer records.
type Message struct {
	Role      string
	Content   string
	ToolCalls []ToolCall
}

// ToolCall is a model-requested function call.
type ToolCall struct {
	ID, Name, Arguments string
}

// StartLLM starts a model-call span. input is the conversation sent.
func (tr *Tracer) StartLLM(ctx context.Context, model string, input []Message) (context.Context, *LLM) {
	ctx, span := tr.t.Start(ctx, "chat "+model, trace.WithSpanKind(trace.SpanKindClient))
	span.SetAttributes(
		attribute.String("traceloop.span.kind", "llm"),
		attribute.String("gen_ai.operation.name", "chat"),
		attribute.String("gen_ai.provider.name", "openai"), // OpenAI-compatible API
		attribute.String("gen_ai.request.model", model),
	)
	if tr.content {
		span.SetAttributes(attribute.String("gen_ai.input.messages", encodeMessages(input)))
	}
	return ctx, &LLM{span: span, tr: tr}
}

// End records token usage and the model's reply.
func (l *LLM) End(responseModel string, inputTokens, outputTokens int, reply *Message, err error) {
	l.span.SetAttributes(
		attribute.Int("gen_ai.usage.input_tokens", inputTokens),
		attribute.Int("gen_ai.usage.output_tokens", outputTokens),
	)
	if responseModel != "" {
		l.span.SetAttributes(attribute.String("gen_ai.response.model", responseModel))
	}
	if err != nil {
		l.span.RecordError(err)
		l.span.SetStatus(codes.Error, err.Error())
	} else {
		l.span.SetStatus(codes.Ok, "")
		if reply != nil && l.tr.content {
			l.span.SetAttributes(attribute.String("gen_ai.output.messages", encodeMessages([]Message{*reply})))
		}
	}
	l.span.End()
}

// Action is the span for one proposed browser action.
type Action struct {
	span trace.Span
	tr   *Tracer
}

// StartAction starts a tool span for a proposed action. args are the
// model's arguments; intent is recorded even when content capture is off,
// because it is the agent's own stated reason, not page content.
func (tr *Tracer) StartAction(ctx context.Context, actionID, tool, intent string, args map[string]any) (context.Context, *Action) {
	ctx, span := tr.t.Start(ctx, "execute_tool "+tool, trace.WithSpanKind(trace.SpanKindInternal))
	span.SetAttributes(
		attribute.String("traceloop.span.kind", "tool"),
		attribute.String("traceloop.entity.name", tool),
		attribute.String("gen_ai.operation.name", "execute_tool"),
		attribute.String("gen_ai.tool.name", tool),
		attribute.String("action_id", actionID),
		attribute.String("governance.intent", clip(intent)),
	)
	if tr.content {
		in, _ := json.Marshal(map[string]any{"inputs": args})
		span.SetAttributes(attribute.String("traceloop.entity.input", clip(string(in))))
	}
	return ctx, &Action{span: span, tr: tr}
}

// Decided records the policy decision.
func (a *Action) Decided(decision, ruleID, risk, element string) {
	a.span.SetAttributes(
		attribute.String("governance.decision", decision),
		attribute.String("governance.rule_id", ruleID),
	)
	if risk != "" {
		a.span.SetAttributes(attribute.String("governance.risk", risk))
	}
	if element != "" {
		a.span.SetAttributes(attribute.String("governance.element", clip(element)))
	}
}

// Signals records page checks that raised the risk.
func (a *Action) Signals(sig []string) {
	if len(sig) > 0 {
		a.span.SetAttributes(attribute.StringSlice("governance.signals", sig))
	}
}

// Policy records which policy version made the decision.
func (a *Action) Policy(version string) {
	if version != "" {
		a.span.SetAttributes(attribute.String("governance.policy", version))
	}
}

// Status values for tool.status.
const (
	StatusSuccess  = "success"
	StatusDenied   = "denied"
	StatusApproval = "approval_required"
	StatusBlocked  = "blocked_by_policy"
	StatusError    = "error"
)

// End finishes the action. output is the text returned to the model.
func (a *Action) End(status, output string, err error) {
	a.span.SetAttributes(attribute.String("tool.status", status))
	if a.tr.content && output != "" {
		out, _ := json.Marshal(map[string]any{"outputs": output})
		a.span.SetAttributes(attribute.String("traceloop.entity.output", clip(string(out))))
	}
	switch {
	case err != nil:
		a.span.RecordError(err)
		a.span.SetStatus(codes.Error, err.Error())
	case status == StatusSuccess:
		a.span.SetStatus(codes.Ok, "")
	default:
		// Denied, blocked and approval-required actions are policy outcomes,
		// not failures of the agent; the decision is in governance.*.
		a.span.SetStatus(codes.Unset, "")
	}
	a.span.End()
}

// messages encodes one message in the OTel GenAI messages format.
func messages(role, text string) string {
	return encodeMessages([]Message{{Role: role, Content: text}})
}

func encodeMessages(msgs []Message) string {
	type part struct {
		Type      string `json:"type"`
		Content   string `json:"content,omitempty"`
		ID        string `json:"id,omitempty"`
		Name      string `json:"name,omitempty"`
		Arguments any    `json:"arguments,omitempty"`
	}
	type msg struct {
		Role  string `json:"role"`
		Parts []part `json:"parts"`
	}
	const maxContent = 4000
	out := make([]msg, 0, len(msgs))
	for _, m := range msgs {
		om := msg{Role: m.Role}
		if m.Content != "" {
			c := m.Content
			if len(c) > maxContent {
				c = strings.ToValidUTF8(c[:maxContent], "") + "…[truncated]"
			}
			om.Parts = append(om.Parts, part{Type: "text", Content: c})
		}
		for _, tc := range m.ToolCalls {
			var args any = tc.Arguments
			var parsed map[string]any
			if json.Unmarshal([]byte(tc.Arguments), &parsed) == nil {
				args = parsed
			}
			om.Parts = append(om.Parts, part{Type: "tool_call", ID: tc.ID, Name: tc.Name, Arguments: args})
		}
		if om.Parts == nil {
			om.Parts = []part{}
		}
		out = append(out, om)
	}
	// Stay under the attribute size limit by dropping the oldest messages,
	// so the value is always valid JSON.
	for {
		b, _ := json.Marshal(out)
		if len(b) <= maxAttrSize || len(out) <= 1 {
			return string(b)
		}
		out = out[1:]
	}
}

func clip(s string) string {
	if len(s) <= maxAttrSize {
		return s
	}
	return strings.ToValidUTF8(s[:maxAttrSize], "") + "…[truncated]"
}
