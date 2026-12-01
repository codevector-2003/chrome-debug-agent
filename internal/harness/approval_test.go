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
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/evidence"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/executor"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/ledger"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/llm"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/policy"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/session"
)

func TestParseDecision(t *testing.T) {
	cases := []struct {
		in      string
		code    string
		approve bool
		ok      bool
	}{
		{"approve K7Q2MX", "K7Q2MX", true, true},
		{"  Deny k7q2mx.", "K7Q2MX", false, true},
		{"yes ABCD23", "ABCD23", true, true},
		{"reject ABCD23", "ABCD23", false, true},
		{"approve", "", false, false},
		{"please approve K7Q2MX and then check the network", "", false, false},
		{"why is the page blank?", "", false, false},
	}
	for _, c := range cases {
		code, approve, ok := parseDecision(c.in)
		if ok != c.ok || code != c.code || approve != c.approve {
			t.Errorf("%q: got (%q,%v,%v)", c.in, code, approve, ok)
		}
	}
	if c := approvalCode(); len(c) != 6 || strings.ContainsAny(c, "01OI") {
		t.Errorf("code %q", c)
	}
}

// TestApprovalE2E walks every approval outcome against a real Chrome, in ask
// mode where every click needs approval. Enable with CHROME_E2E=1.
func TestApprovalE2E(t *testing.T) {
	if os.Getenv("CHROME_E2E") != "1" {
		t.Skip("set CHROME_E2E=1 to run against a real Chrome")
	}
	cmd := strings.Fields(os.Getenv("MCP_COMMAND"))
	if len(cmd) == 0 {
		cmd = []string{"npx", "-y", "chrome-devtools-mcp@1.13.0"}
	}
	dir := t.TempDir()
	ledgerPath := filepath.Join(dir, "ledger.jsonl")
	led, _ := ledger.Open(ledgerPath)
	defer led.Close()

	textRe := regexp.MustCompile(`uid=(\S+) "This domain`)
	var textUID string
	clickText := func(id string) []llm.ToolCall {
		return []llm.ToolCall{
			call(id, "click", map[string]any{"uid": textUID, "intent": "select the intro text to reproduce the bug"}),
			call(id+"b", "list_console_messages", map[string]any{"intent": "check errors after the click"}),
		}
	}
	model := &scripted{t: t, calls: func(step int, last string) []llm.ToolCall {
		switch step {
		case 0:
			return []llm.ToolCall{call("s0", "navigate", map[string]any{"url": "https://example.com/", "intent": "open the page"})}
		case 1:
			return []llm.ToolCall{call("s1", "take_snapshot", map[string]any{"intent": "find the elements"})}
		case 2:
			if m := textRe.FindStringSubmatch(last); m != nil {
				textUID = m[1]
			}
			return clickText("s2") // -> pending (approve)
		case 4:
			return clickText("s4") // -> pending (deny)
		case 6:
			return clickText("s6") // -> pending (expires)
		case 7:
			return clickText("s7") // -> pending (superseded)
		}
		return nil // steps 3, 5, 8: the model finishes
	}}

	ttl := 3 * time.Second
	h := New(Config{
		MaxSteps: 10, MaxClicks: 5, MaxHighRisk: 2, MaxToolOutputChars: 8000, ApprovalTTL: ttl,
		MaxWallTime: 3 * time.Minute, MaxHistory: 200, Evidence: evidence.Dir{Root: filepath.Join(dir, "evidence")}, Env: "test",
		Browser: executor.Options{Command: cmd, ToolTimeout: 60 * time.Second},
	}, model, &policy.Engine{Allowed: []string{"example.com"}, Resolver: policy.DefaultResolver}, led,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	mgr := session.NewManager(1, time.Minute, nil)
	defer mgr.CloseAll()
	s, _ := mgr.Create("alice", policy.ModeAsk)
	ctx := context.Background()

	phases := func(actionID string) []string {
		recs, _ := led.Session(s.ID)
		var out []string
		for _, r := range recs {
			if r.ActionID == actionID {
				out = append(out, string(r.Phase)+":"+r.Result)
			}
		}
		return out
	}

	// 1. The click pauses. The card leads with checked facts.
	reply, err := h.Turn(ctx, s, "Why is example.com broken?")
	if err != nil {
		t.Fatal(err)
	}
	ap := s.Pending()
	if ap == nil {
		t.Fatalf("expected a pending approval, got reply %q", reply)
	}
	for _, want := range []string{"Approval needed", ap.Code, `Element: text "This domain`, "On page: https://example.com/", "ask-interact-ask-mode", "The agent says:"} {
		if !strings.Contains(reply, want) {
			t.Errorf("card is missing %q:\n%s", want, reply)
		}
	}
	if !isWebP(ap.Screenshot) || ap.ScreenshotMIME != "image/webp" {
		t.Errorf("approval should carry a WebP screenshot of the page, got %q", ap.ScreenshotMIME)
	}
	if s.Clicks != 0 {
		t.Fatal("nothing may run before approval")
	}
	last := s.History[len(s.History)-1]
	if last.Role != "tool" || !strings.Contains(last.Content, "waiting for the user's approval") {
		t.Fatalf("the second tool call in the step must be answered as not run, got %+v", last)
	}

	// 2. A wrong code changes nothing.
	reply, _ = h.Turn(ctx, s, "approve ZZZZZZ")
	if s.Pending() == nil || !strings.Contains(reply, "No pending action has code ZZZZZZ") {
		t.Fatalf("wrong code: pending=%v reply=%q", s.Pending() != nil, reply)
	}

	// 3. Approving in the chat runs the click and continues.
	if reply, err = h.Turn(ctx, s, "approve "+ap.Code); err != nil || reply != "done" {
		t.Fatalf("approve: %q %v", reply, err)
	}
	if s.Pending() != nil || s.Clicks != 1 {
		t.Fatalf("after approve: pending=%v clicks=%d", s.Pending() != nil, s.Clicks)
	}
	if got := strings.Join(phases(ap.ActionID), " "); !strings.Contains(got, "APPROVAL_REQUESTED") ||
		!strings.Contains(got, "APPROVED") || !strings.Contains(got, "COMPLETED:OK") {
		t.Fatalf("approved action phases: %s", got)
	}
	if !strings.Contains(s.History[len(s.History)-2].Content, "The user approved click") {
		t.Errorf("the model should be told the action ran: %q", s.History[len(s.History)-2].Content)
	}

	// 4. Denying through the API path does not run it or use the budget.
	if _, err = h.Turn(ctx, s, "try clicking again"); err != nil || s.Pending() == nil {
		t.Fatalf("second pause: %v", err)
	}
	ap2 := s.Pending()
	if reply, err = h.Resolve(ctx, s, ap2.ActionID, false); err != nil || reply != "done" {
		t.Fatalf("deny: %q %v", reply, err)
	}
	if s.Clicks != 1 {
		t.Fatalf("a denied click must not run, clicks=%d", s.Clicks)
	}
	if got := strings.Join(phases(ap2.ActionID), " "); !strings.Contains(got, "REJECTED") || strings.Contains(got, "COMPLETED") {
		t.Fatalf("denied action phases: %s", got)
	}

	// 5. An approval that waited too long is refused.
	if _, err = h.Turn(ctx, s, "and again"); err != nil || s.Pending() == nil {
		t.Fatalf("third pause: %v", err)
	}
	ap3 := s.Pending()
	time.Sleep(ttl + 200*time.Millisecond)
	if _, err = h.Resolve(ctx, s, ap3.ActionID, true); !errors.Is(err, ErrExpired) {
		t.Fatalf("want ErrExpired, got %v", err)
	}
	if s.Clicks != 1 || !strings.Contains(strings.Join(phases(ap3.ActionID), " "), "EXPIRED") {
		t.Fatalf("expired: clicks=%d phases=%v", s.Clicks, phases(ap3.ActionID))
	}

	// 6. A new message instead of a decision cancels the pending action.
	if _, err = h.Turn(ctx, s, "one more time"); err != nil || s.Pending() == nil {
		t.Fatalf("fourth pause: %v", err)
	}
	ap4 := s.Pending()
	if reply, err = h.Turn(ctx, s, "never mind, just summarise"); err != nil || reply != "done" {
		t.Fatalf("supersede: %q %v", reply, err)
	}
	if s.Pending() != nil || !strings.Contains(strings.Join(phases(ap4.ActionID), " "), "SUPERSEDED") {
		t.Fatalf("superseded: pending=%v phases=%v", s.Pending() != nil, phases(ap4.ActionID))
	}
	if _, err = h.Resolve(ctx, s, ap4.ActionID, true); !errors.Is(err, ErrNoPending) {
		t.Fatalf("a cancelled approval cannot be approved later, got %v", err)
	}

	if err := ledger.Verify(ledgerPath); err != nil {
		t.Fatal(err)
	}
	shot, _ := filepath.Glob(filepath.Join(dir, "evidence", s.ID, "*-approval.webp"))
	if len(shot) != 4 {
		t.Errorf("want 4 approval screenshots saved as evidence, got %d", len(shot))
	}
}

func TestPendingApprovalExpiresOnRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ledger.jsonl")
	l, _ := ledger.Open(path)
	l.Append(ledger.Record{SessionID: "s", ActionID: "a1", Phase: ledger.Decided, Decision: "ask"})
	l.Append(ledger.Record{SessionID: "s", ActionID: "a1", Phase: ledger.ApprovalRequested})
	l.Append(ledger.Record{SessionID: "s", ActionID: "a2", Phase: ledger.ApprovalRequested})
	l.Append(ledger.Record{SessionID: "s", ActionID: "a2", Phase: ledger.Approved})
	l.Close()

	l2, err := ledger.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	recs, _ := l2.Session("s")
	l2.Close()
	got := map[string]ledger.Phase{}
	for _, r := range recs[4:] {
		got[r.ActionID] = r.Phase
	}
	// a1 was never decided: expired. a2 was approved but never completed:
	// its outcome is unknown.
	if got["a1"] != ledger.Expired || got["a2"] != ledger.OutcomeUnknown || len(got) != 2 {
		t.Fatalf("recovery records: %v", got)
	}
}

// isWebP reports whether b is a WebP image (RIFF....WEBP).
func isWebP(b []byte) bool {
	return len(b) > 12 && string(b[0:4]) == "RIFF" && string(b[8:12]) == "WEBP"
}
