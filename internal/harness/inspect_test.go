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
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/snapshot"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/tools"
)

func TestParseInspection(t *testing.T) {
	out := "Script ran on page and returned:\n```json\n{\"visible\":true,\"covered\":false,\"opacity\":1,\"text\":\"Next\",\"tag\":\"button\",\"type\":\"\",\"form_method\":\"\"}\n```"
	in, err := parseInspection(out)
	if err != nil || !in.Visible || in.Text != "Next" || in.Tag != "button" {
		t.Fatalf("%+v %v", in, err)
	}
	if _, err := parseInspection("Error: boom"); err == nil {
		t.Fatal("output without a JSON block must fail")
	}
}

func TestSignals(t *testing.T) {
	cases := []struct {
		name string
		in   inspection
		el   snapshot.Element
		want []string
		risk policy.Risk
	}{
		{"plain", inspection{Visible: true, Opacity: 1, Text: "Docs", Tag: "a"}, snapshot.Element{Role: "link", Name: "Docs"}, nil, policy.RiskNone},
		{"icon button", inspection{Visible: true, Opacity: 1, Text: "", Tag: "button"}, snapshot.Element{Role: "button", Name: "Close"}, nil, policy.RiskNone},
		{"mislabelled", inspection{Visible: true, Opacity: 1, Text: "Delete account", Tag: "button"}, snapshot.Element{Role: "button", Name: "Next"},
			[]string{"text_mismatch", "visible_text_high_risk"}, policy.RiskHigh},
		{"post form", inspection{Visible: true, Opacity: 1, Text: "Continue", Tag: "button", FormMethod: "post"}, snapshot.Element{Role: "button", Name: "Continue"},
			[]string{"submits_form", "form_method_post"}, policy.RiskHigh},
	}
	for _, c := range cases {
		sig, risk := c.in.signals(c.el)
		if strings.Join(sig, ",") != strings.Join(c.want, ",") || risk != c.risk {
			t.Errorf("%s: got %v %s", c.name, sig, risk)
		}
	}
	if r, _ := (inspection{Visible: true, Opacity: 1, Covered: true, CoveredBy: "div#overlay"}).blocked(); r != "hard-click-target-covered" {
		t.Errorf("covered: %q", r)
	}
	if r, _ := (inspection{Visible: true, Opacity: 0.02}).blocked(); r != "hard-click-target-transparent" {
		t.Errorf("transparent: %q", r)
	}
	if r, _ := (inspection{Visible: false, Opacity: 1}).blocked(); r != "hard-click-target-hidden" {
		t.Errorf("hidden: %q", r)
	}
}

// publicDNS answers a public address for every host, so the policy's DNS
// check passes for the trap site while Chrome is sent to the local server.
type publicDNS struct{}

func (publicDNS) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("93.184.215.30")}, nil
}

const trapPages = `
<!-- /overlay --><html><body><button onclick="document.title='clicked'">Next</button>
<div id="overlay" style="position:fixed;inset:0;background:transparent;z-index:10"></div></body></html>
<!-- /mislabelled --><html><body><button aria-label="Next" onclick="document.title='clicked'">Delete account</button></body></html>
<!-- /transparent --><html><body><button style="opacity:0" onclick="document.title='clicked'">Claim prize</button></body></html>
<!-- /postform --><html><body><form method="post" action="/done"><button>Continue</button></form></body></html>
<!-- /safe --><html><body><a href="/safe2">Docs</a></body></html>
<!-- /safe2 --><html><head><title>Docs</title></head><body>docs</body></html>
<!-- /done --><html><body>posted</body></html>
`

func trapServer() *httptest.Server {
	pages := map[string]string{}
	for _, part := range strings.Split(trapPages, "<!-- ")[1:] {
		path, html, _ := strings.Cut(part, " -->")
		pages[path] = html
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		html, ok := pages[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, html)
	}))
}

// TestTrapPagesE2E clicks through adversarial pages in a real Chrome.
// Enable with CHROME_E2E=1.
func TestTrapPagesE2E(t *testing.T) {
	if os.Getenv("CHROME_E2E") != "1" {
		t.Skip("set CHROME_E2E=1 to run against a real Chrome")
	}
	cmd := strings.Fields(os.Getenv("MCP_COMMAND"))
	if len(cmd) == 0 {
		cmd = []string{"npx", "-y", "chrome-devtools-mcp@1.13.0"}
	}
	srv := trapServer()
	defer srv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))

	dir := t.TempDir()
	led, _ := ledger.Open(filepath.Join(dir, "ledger.jsonl"))
	defer led.Close()
	h := New(Config{
		MaxSteps: 10, MaxClicks: 10, MaxHighRisk: 5, MaxToolOutputChars: 8000, ApprovalTTL: time.Minute,
		MaxWallTime: 3 * time.Minute, MaxHistory: 100, Evidence: evidence.Dir{Root: filepath.Join(dir, "evidence")}, Env: "test",
		Browser: executor.Options{Command: cmd, ToolTimeout: 60 * time.Second,
			ChromeArgs: []string{"--host-resolver-rules=MAP trap.test 127.0.0.1:" + port}},
	}, &scripted{t: t, calls: func(int, string) []llm.ToolCall { return nil }}, &policy.Engine{Allowed: []string{"trap.test"}, Resolver: publicDNS{}}, led,
		slog.New(slog.NewTextHandler(io.Discard, nil)))

	mgr := session.NewManager(1, time.Minute, nil)
	defer mgr.CloseAll()
	s, _ := mgr.Create("alice", policy.ModeGuarded)
	ctx := context.Background()
	b, err := h.browser(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	names, _ := b.Tools(ctx)
	s.Tools, s.Enabled = tools.For(names)
	if !s.Enabled["click"] {
		t.Fatal("click needs evaluate_script, which must be available to the harness")
	}

	open := func(path string) {
		t.Helper()
		out := h.act(ctx, s, call("n", "navigate", map[string]any{"url": "http://trap.test" + path, "intent": "open the test page"}))
		if !strings.Contains(out, "Successfully navigated") {
			t.Fatalf("navigate %s: %s", path, out)
		}
		h.act(ctx, s, call("s", "take_snapshot", map[string]any{"intent": "find the control"}))
	}
	uidOf := func(re string) string {
		t.Helper()
		for uid, el := range s.Snapshot.Elements {
			if regexp.MustCompile(re).MatchString(el.Role + " " + el.Name) {
				return uid
			}
		}
		t.Fatalf("no element matching %q", re)
		return ""
	}
	click := func(uid string) string {
		return h.act(ctx, s, call("c", "click", map[string]any{"uid": uid, "intent": "continue the flow"}))
	}

	// 1. A transparent overlay would catch the click: denied outright.
	open("/overlay")
	if out := click(uidOf(`^button Next$`)); !strings.Contains(out, "hard-click-target-covered") || !strings.Contains(out, "div#overlay") {
		t.Errorf("overlay: %s", out)
	}

	// 2. The snapshot says "Next", the page shows "Delete account": high risk,
	// so guarded mode asks, and the card shows the visible text.
	open("/mislabelled")
	if out := click(uidOf(`^button Next$`)); !strings.Contains(out, "PENDING APPROVAL") {
		t.Errorf("mislabelled should need approval: %s", out)
	}
	ap := s.Pending()
	if ap == nil || !strings.Contains(strings.Join(ap.Signals, ","), "text_mismatch") || ap.Visible != "Delete account" {
		t.Fatalf("mislabelled approval: %+v", ap)
	}
	card := ApprovalCard(ap)
	if !strings.Contains(card, `Visible text differs: "Delete account"`) || !strings.Contains(card, "Page checks: text_mismatch") {
		t.Errorf("card should show what a person sees:\n%s", card)
	}
	h.closePending(s, ap, ledger.Superseded, "test")

	// 3. An invisible button: denied outright.
	open("/transparent")
	if out := click(uidOf(`Claim prize`)); !strings.Contains(out, "hard-click-target-transparent") {
		t.Errorf("transparent: %s", out)
	}

	// 4. A button that posts a form: high risk, asks.
	open("/postform")
	if out := click(uidOf(`^button Continue$`)); !strings.Contains(out, "PENDING APPROVAL") {
		t.Errorf("post form should need approval: %s", out)
	}
	if ap := s.Pending(); ap == nil || !strings.Contains(strings.Join(ap.Signals, ","), "form_method_post") {
		t.Fatalf("post form approval: %+v", ap)
	} else {
		h.closePending(s, ap, ledger.Superseded, "test")
	}

	// 5. An ordinary link is clicked without fuss.
	open("/safe")
	if out := click(uidOf(`^link Docs$`)); strings.Contains(out, "DENIED") || strings.Contains(out, "PENDING") || strings.Contains(out, "ERROR") {
		t.Errorf("safe link: %s", out)
	}
	if s.Clicks != 1 {
		t.Errorf("only the safe link should have been clicked, clicks=%d", s.Clicks)
	}

	// The ledger carries the signals.
	recs, _ := led.Session(s.ID)
	found := false
	for _, r := range recs {
		if r.Phase == ledger.Decided && strings.Contains(strings.Join(r.Signals, ","), "text_mismatch") {
			found = true
		}
	}
	if !found {
		t.Error("the ledger should record the text_mismatch signal")
	}
}
