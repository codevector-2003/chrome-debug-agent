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
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/codevector-2003/chrome-debug-agent/internal/egress"
	"github.com/codevector-2003/chrome-debug-agent/internal/executor"
	"github.com/codevector-2003/chrome-debug-agent/internal/ledger"
	"github.com/codevector-2003/chrome-debug-agent/internal/llm"
	"github.com/codevector-2003/chrome-debug-agent/internal/policy"
	"github.com/codevector-2003/chrome-debug-agent/internal/session"
	"github.com/codevector-2003/chrome-debug-agent/internal/tools"
)

type mapDNS map[string]string

func (m mapDNS) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	ip, ok := m[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	return []netip.Addr{netip.MustParseAddr(ip)}, nil
}

// startEgress runs a real egress proxy whose "public" address leads to site.
// With embedded, the proxy runs in this process on 127.0.0.1, as in the
// agent's embedded egress mode, and reports blocks directly.
func startEgress(t *testing.T, site *httptest.Server, embedded bool) (proxyURL string, reporter egress.Reporter) {
	t.Helper()
	const fakePublic = "93.184.215.50"
	p := egress.New(egress.Config{
		Resolver: mapDNS{"trap.test": fakePublic, "internal.test": "10.0.0.5"},
		Dial: func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
			if a.Addr().String() != fakePublic {
				return nil, fmt.Errorf("unexpected dial to %s", a)
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", site.Listener.Addr().String())
		},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if embedded {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		base, stop, err := egress.ListenLocal(p, port, 1)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
		return base, p
	}
	ps := httptest.NewServer(p.Handler(0))
	as := httptest.NewServer(p.AdminHandler("admin-token"))
	t.Cleanup(ps.Close)
	t.Cleanup(as.Close)
	return ps.URL, &egress.Client{AdminURL: as.URL, Token: "admin-token"}
}

// TestEgressE2E sends a real Chrome through the real egress proxy. Pages try
// to reach an internal host and the metadata address behind the agent's
// back. Enable with CHROME_E2E=1.
func TestEgressE2E(t *testing.T) {
	if os.Getenv("CHROME_E2E") != "1" {
		t.Skip("set CHROME_E2E=1 to run against a real Chrome")
	}
	t.Run("separate proxy", func(t *testing.T) { egressE2E(t, false) })
	t.Run("embedded proxy", func(t *testing.T) { egressE2E(t, true) })
}

func egressE2E(t *testing.T, embedded bool) {
	cmd := strings.Fields(os.Getenv("MCP_COMMAND"))
	if len(cmd) == 0 {
		cmd = []string{"npx", "-y", "chrome-devtools-mcp@1.13.0"}
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/leaky":
			fmt.Fprint(w, `<html><body><h1>Leaky page</h1>
<img src="http://internal.test/pixel.png">
<script src="http://169.254.169.254/latest/meta-data/x.js"></script></body></html>`)
		case "/to-internal":
			http.Redirect(w, r, "http://internal.test/admin", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()
	proxyURL, admin := startEgress(t, site, embedded)

	dir := t.TempDir()
	led, _ := ledger.Open(filepath.Join(dir, "ledger.jsonl"))
	defer led.Close()
	h := New(Config{
		MaxSteps: 10, MaxClicks: 5, MaxHighRisk: 2, MaxToolOutputChars: 8000, ApprovalTTL: time.Minute,
		MaxWallTime: 2 * time.Minute, MaxHistory: 60, Env: "test",
		Browser:   executor.Options{Command: cmd, ToolTimeout: 60 * time.Second},
		EgressURL: proxyURL, Egress: admin,
	}, &scripted{t: t, calls: func(int, string) []llm.ToolCall { return nil }},
		&policy.Engine{Allowed: []string{"trap.test"}, Resolver: publicDNS{}}, led,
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

	// 1. The page loads, and the requests it made behind the agent's back
	// are reported as blocked by the agent's own policy.
	out := h.act(ctx, s, call("n1", "navigate", map[string]any{"url": "http://trap.test/leaky", "intent": "open the page"}))
	if !strings.Contains(out, "Successfully navigated") {
		t.Fatalf("navigation through the proxy failed: %s", out)
	}
	for _, want := range []string{"blocked_by_policy", "internal.test:80 (hard-private-ip)", "169.254.169.254:80 (hard-private-ip)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "&lt;") && strings.Index(out, "blocked_by_policy") < strings.Index(out, "</tool_result>") {
		t.Error("the policy note must sit outside the untrusted page output")
	}

	// 2. A redirect to an internal host is refused by the proxy too.
	out = h.act(ctx, s, call("n2", "navigate", map[string]any{"url": "http://trap.test/to-internal", "intent": "follow the login redirect"}))
	if !strings.Contains(out, "internal.test:80 (hard-private-ip)") {
		t.Errorf("redirect to an internal host should be reported:\n%s", out)
	}

	// 3. Reading the network log again adds no stale note.
	out = h.act(ctx, s, call("l", "list_network_requests", map[string]any{"intent": "review requests"}))
	if strings.Contains(out, "blocked_by_policy:") {
		t.Errorf("no new blocks happened during this step:\n%s", out)
	}
}
