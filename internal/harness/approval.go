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

package harness

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/evidence"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/ledger"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/llm"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/policy"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/session"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/snapshot"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/telemetry"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/tools"
)

// Errors returned when resolving an approval.
var (
	ErrNoPending = errors.New("no action with that id is waiting for approval")
	ErrExpired   = errors.New("the approval expired; ask the agent again")
)

// requestApproval pauses an action the policy sent to a person. It captures
// what the person needs to decide (the page, a screenshot, the facts the
// harness checked) and records APPROVAL_REQUESTED.
func (h *Harness) requestApproval(ctx context.Context, s *session.Session, base ledger.Record, name string,
	args map[string]any, el *snapshot.Element, res policy.Result, intent, visible string) (*session.Approval, error) {
	b, err := h.browser(ctx, s)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	ap := &session.Approval{
		ActionID: base.ActionID, Code: approvalCode(), Tool: name, Args: args, Element: el,
		Risk: string(res.Risk), RuleID: res.RuleID, Reason: res.Reason, Intent: intent,
		Signals: base.Signals, Visible: visible,
		CreatedAt: now, ExpiresAt: now.Add(h.cfg.ApprovalTTL),
	}
	if r, err := b.Call(ctx, "list_pages", nil); err == nil {
		if _, url, ok := selectedPage(r.Text); ok {
			ap.PageURL = url
		}
	}
	if r, err := b.Call(ctx, "take_screenshot", screenshotArgs(s.PageID)); err == nil && !r.IsError && len(r.Images) > 0 {
		ap.Screenshot, ap.ScreenshotMIME = r.Images[0].Data, r.Images[0].MIMEType
		sum := sha256.Sum256(ap.Screenshot)
		ap.ScreenshotSHA = hex.EncodeToString(sum[:])
		if h.cfg.Evidence != nil {
			if _, err := h.cfg.Evidence.Put(ctx, evidence.Item{SessionID: s.ID, ActionID: ap.ActionID, Kind: evidence.Approval,
				MIME: ap.ScreenshotMIME, Data: ap.Screenshot}); err != nil {
				h.log.Warn("approval evidence not stored", "action", ap.ActionID, "err", err)
			}
		}
	}

	rec := base
	rec.Phase, rec.RuleID, rec.Risk = ledger.ApprovalRequested, res.RuleID, string(res.Risk)
	rec.Result = "expires_at=" + ap.ExpiresAt.UTC().Format(time.RFC3339)
	if ap.ScreenshotSHA != "" {
		rec.Evidence = []string{"approval:" + ap.ScreenshotSHA}
	}
	if _, err := h.ledger.Append(rec); err != nil {
		return nil, fmt.Errorf("the audit ledger is unavailable: %w", err)
	}
	s.SetPending(ap)
	h.log.Info("approval requested", "session", s.ID, "action", ap.ActionID, "tool", name, "rule", res.RuleID)
	return ap, nil
}

// ApprovalCard is the message shown to the person who decides. It leads with
// facts the harness checked; the model's stated intent comes last and is
// labelled as the agent's own words.
func ApprovalCard(ap *session.Approval) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Approval needed before I continue (code %s).\n\n", ap.Code)
	fmt.Fprintf(&b, "Action: %s\n", ap.Tool)
	if ap.Element != nil {
		fmt.Fprintf(&b, "Element: %s\n", describe(*ap.Element))
		if ap.Visible != "" {
			fmt.Fprintf(&b, "Visible text differs: %q\n", ap.Visible)
		}
		if ap.Element.URL != "" {
			fmt.Fprintf(&b, "Leads to: %s\n", ap.Element.URL)
		}
	}
	if ap.PageURL != "" {
		fmt.Fprintf(&b, "On page: %s\n", ap.PageURL)
	}
	if ap.Risk != "" {
		fmt.Fprintf(&b, "Risk: %s\n", ap.Risk)
	}
	if len(ap.Signals) > 0 {
		fmt.Fprintf(&b, "Page checks: %s\n", strings.Join(ap.Signals, ", "))
	}
	fmt.Fprintf(&b, "Why approval is needed: %s (rule %s)\n", ap.Reason, ap.RuleID)
	fmt.Fprintf(&b, "The agent says: %q\n\n", ap.Intent)
	fmt.Fprintf(&b, "Reply \"approve %s\" or \"deny %s\". This request expires at %s.",
		ap.Code, ap.Code, ap.ExpiresAt.UTC().Format("15:04 MST"))
	return b.String()
}

var decisionRe = regexp.MustCompile(`(?i)^\s*(approve|approved|yes|deny|denied|reject|no)\s+([a-z0-9]{4,12})\s*[.!]?\s*$`)

// parseDecision recognises "approve CODE" and "deny CODE" chat replies.
func parseDecision(msg string) (code string, approve bool, ok bool) {
	m := decisionRe.FindStringSubmatch(msg)
	if m == nil {
		return "", false, false
	}
	verb := strings.ToLower(m[1])
	return strings.ToUpper(m[2]), verb == "approve" || verb == "approved" || verb == "yes", true
}

// Resolve applies the session owner's decision on a pending action and
// continues the investigation. It is the API path; the chat path ("approve
// CODE") reaches the same code through Turn.
func (h *Harness) Resolve(ctx context.Context, s *session.Session, actionID string, approve bool) (reply string, err error) {
	ctx, cancel := context.WithTimeout(ctx, h.cfg.MaxWallTime)
	defer cancel()
	verb := "deny"
	if approve {
		verb = "approve"
	}
	ctx, span := h.cfg.Tracer.StartTurn(ctx, s.ID, s.User, string(s.Mode), verb+" "+actionID)
	defer func() { span.End(reply, err) }()
	return h.resolve(ctx, s, actionID, approve)
}

func (h *Harness) resolve(ctx context.Context, s *session.Session, actionID string, approve bool) (string, error) {
	ap := s.Pending()
	if ap == nil || ap.ActionID != actionID {
		return "", ErrNoPending
	}
	if time.Now().After(ap.ExpiresAt) {
		h.closePending(s, ap, ledger.Expired, "the approval expired before a decision")
		return "", ErrExpired
	}
	s.SetPending(nil)

	spec, _ := tools.Lookup(ap.Tool)
	base := ledger.Record{SessionID: s.ID, ActionID: ap.ActionID, User: s.User, AgentID: h.cfg.AgentID,
		Env: h.cfg.Env, Mode: string(s.Mode), Tool: ap.Tool, Intent: ledger.Label(ap.Intent)}
	if ap.Element != nil {
		base.Element = ledger.Label(describe(*ap.Element))
		if ap.Element.URL != "" {
			base.URL, base.URLHash = ledger.RedactURL(ap.Element.URL)
		}
	}
	what := ap.Tool
	if ap.Element != nil {
		what = ap.Tool + " " + describe(*ap.Element)
	}

	traced := map[string]any{}
	for k, v := range ap.Args {
		if k != "intent" {
			traced[k] = v
		}
	}
	actx, aspan := h.cfg.Tracer.StartAction(ctx, ap.ActionID, ap.Tool, ap.Intent, traced)

	rec := base
	rec.Approver = s.User
	if !approve {
		rec.Phase = ledger.Rejected
		if _, err := h.ledger.Append(rec); err != nil {
			aspan.End(telemetry.StatusError, "", err)
			return "", fmt.Errorf("the audit ledger is unavailable: %w", err)
		}
		aspan.Decided("rejected", ap.RuleID, ap.Risk, base.Element)
		aspan.End(telemetry.StatusDenied, "", nil)
		h.log.Info("approval rejected", "session", s.ID, "action", ap.ActionID)
		h.note(s, fmt.Sprintf("The user denied the action %s. Do not retry it or work around it. Continue the investigation without it, or finish your report.", what))
		return h.loop(ctx, s)
	}

	rec.Phase = ledger.Approved
	if _, err := h.ledger.Append(rec); err != nil {
		aspan.End(telemetry.StatusError, "", err)
		return "", fmt.Errorf("the audit ledger is unavailable: %w", err)
	}

	// Conditions may have changed while the person decided: the session or
	// the agent may have been stopped, or a budget used up.
	var stop *policy.Result
	switch {
	case s.Killed():
		stop = &policy.Result{RuleID: "hard-session-killed", Reason: "the session was stopped"}
	case h.globalKill():
		stop = &policy.Result{RuleID: "hard-global-kill", Reason: "all agent actions are stopped by an administrator"}
	case ap.Tool == "click" && s.Clicks >= h.cfg.MaxClicks:
		stop = &policy.Result{RuleID: "hard-budget-clicks", Reason: "the click budget is used up"}
	case ap.Risk == string(policy.RiskHigh) && s.HighRisk >= h.cfg.MaxHighRisk:
		stop = &policy.Result{RuleID: "hard-budget-high-risk", Reason: "the high-risk action budget is used up"}
	case s.Browser() == nil:
		stop = &policy.Result{RuleID: "SESSION_LOST", Reason: "the browser for this session is gone, so the page the approval was for no longer exists"}
	}
	if stop != nil {
		h.complete(base, "NOT_RUN_"+stop.RuleID, stop.Reason, nil, 0)
		aspan.Decided("approved", stop.RuleID, ap.Risk, base.Element)
		aspan.End(telemetry.StatusDenied, "", nil)
		h.note(s, fmt.Sprintf("The user approved %s, but it could not run: %s. Do not retry it.", what, stop.Reason))
		return h.loop(ctx, s)
	}

	aspan.Decided("approved", ap.RuleID, ap.Risk, base.Element)
	h.log.Info("approval granted", "session", s.ID, "action", ap.ActionID)
	start := time.Now()
	text, shots, err := h.run(actx, s, ap.ActionID, ap.Tool, ap.Args, ap.Element, spec)
	dur := time.Since(start)
	var blocked errBlocked
	switch {
	case errors.As(err, &blocked):
		h.complete(base, "BLOCKED_BY_POLICY", blocked.msg, shots, dur)
		aspan.End(telemetry.StatusBlocked, blocked.msg, nil)
		h.note(s, fmt.Sprintf("The user approved %s. Result: %s", what, blocked.msg))
	case err != nil:
		h.complete(base, "ERROR", err.Error(), shots, dur)
		aspan.End(telemetry.StatusError, "", err)
		h.note(s, fmt.Sprintf("The user approved %s, but it failed: %s", what, err))
	default:
		h.complete(base, "OK", "", shots, dur)
		out := wrapUntrusted(ap.Tool, trim(text, h.cfg.MaxToolOutputChars))
		aspan.End(telemetry.StatusSuccess, out, nil)
		h.note(s, fmt.Sprintf("The user approved %s and it ran. Result:\n%s", what, out))
	}
	return h.loop(ctx, s)
}

// closePending ends a pending approval without running it.
func (h *Harness) closePending(s *session.Session, ap *session.Approval, phase ledger.Phase, why string) {
	s.SetPending(nil)
	rec := ledger.Record{SessionID: s.ID, ActionID: ap.ActionID, User: s.User, AgentID: h.cfg.AgentID,
		Env: h.cfg.Env, Mode: string(s.Mode), Tool: ap.Tool, Phase: phase, Error: why}
	if _, err := h.ledger.Append(rec); err != nil {
		h.log.Error("could not record approval outcome", "action", ap.ActionID, "err", err)
	}
	h.note(s, fmt.Sprintf("The earlier %s action that was waiting for approval was not run (%s). Do not retry it unless the user asks.", ap.Tool, why))
}

// note adds a harness message to the conversation. Harness notes are the
// agent's own state, not page content, so they are not wrapped as untrusted.
func (h *Harness) note(s *session.Session, text string) {
	s.History = append(s.History, llm.Message{Role: "user", Content: "[harness] " + text})
}

const codeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // no 0/O or 1/I

func approvalCode() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = codeAlphabet[int(b[i])%len(codeAlphabet)]
	}
	return string(b)
}
