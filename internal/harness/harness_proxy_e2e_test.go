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
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/bridge"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/evidence"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/executor"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/ledger"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/llm"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/policy"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/session"
)

// TestProxyE2E runs the agent in proxy mode against the real mcp-bridge and
// Chrome. The bridge hides click and hover, standing in for tools switched
// off in the Agent Manager console. Enable with CHROME_E2E=1.
func TestProxyE2E(t *testing.T) {
	if os.Getenv("CHROME_E2E") != "1" {
		t.Skip("set CHROME_E2E=1 to run against a real Chrome")
	}
	cmd := strings.Fields(os.Getenv("MCP_COMMAND"))
	if len(cmd) == 0 {
		cmd = []string{"npx", "-y", "chrome-devtools-mcp@1.13.0"}
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	br := bridge.New(bridge.Config{
		Command:   cmd,
		Flags:     executor.Options{FilesystemRoot: t.TempDir()}.Flags(),
		Token:     "bridge-secret",
		HideTools: []string{"click", "hover"},
		Log:       bridgeLog(),
	})
	srv := httptest.NewServer(br)
	defer srv.Close()
	ctx := context.Background()

	// A wrong key is refused.
	if _, err := executor.Start(ctx, executor.Options{ProxyURL: srv.URL, ProxyAPIKey: "wrong"}); err == nil {
		t.Fatal("connecting with a wrong key must fail")
	}

	// The bridge refuses arguments that would write files or run scripts.
	raw, err := executor.Start(ctx, executor.Options{ProxyURL: srv.URL, ProxyAPIKey: "bridge-secret", ToolTimeout: 60 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	r, err := raw.Call(ctx, "take_screenshot", map[string]any{"pageId": 1, "filePath": "/tmp/x.png"})
	if err != nil || !r.IsError || !strings.Contains(r.Text, "refused by the bridge") {
		t.Fatalf("filePath must be refused: %+v %v", r, err)
	}
	r, err = raw.Call(ctx, "navigate_page", map[string]any{"pageId": 1, "type": "url", "url": "about:blank", "initScript": "alert(1)"})
	if err != nil || !r.IsError || !strings.Contains(r.Text, "initScript") {
		t.Fatalf("initScript must be refused: %+v %v", r, err)
	}
	raw.Close()

	dir := t.TempDir()
	led, _ := ledger.Open(filepath.Join(dir, "ledger.jsonl"))
	defer led.Close()

	var offered []string
	model := &scripted{t: t, calls: func(step int, last string) []llm.ToolCall {
		switch step {
		case 0:
			return []llm.ToolCall{call("p0", "navigate", map[string]any{"url": "https://example.com/", "intent": "open the page"})}
		case 1:
			return []llm.ToolCall{call("p1", "take_snapshot", map[string]any{"intent": "see the elements"})}
		case 2:
			// Not offered, because the console switched it off.
			return []llm.ToolCall{call("p2", "click", map[string]any{"uid": "1_1", "intent": "focus the text"})}
		}
		return nil
	}}
	recorder := &toolRecorder{inner: model, offered: &offered}

	h := New(Config{
		MaxSteps: 10, MaxClicks: 5, MaxHighRisk: 2, MaxToolOutputChars: 8000,
		MaxWallTime: 3 * time.Minute, MaxHistory: 60, Evidence: evidence.Dir{Root: filepath.Join(dir, "evidence")}, Env: "test",
		Browser: executor.Options{ProxyURL: srv.URL, ProxyAPIKey: "bridge-secret", ToolTimeout: 60 * time.Second},
	}, recorder, &policy.Engine{Allowed: []string{"example.com"}, Resolver: policy.DefaultResolver}, led, quiet)

	mgr := session.NewManager(1, time.Minute, nil)
	s, _ := mgr.Create("alice", policy.ModeGuarded)
	if _, err := h.Turn(ctx, s, "check example.com"); err != nil {
		t.Fatal(err)
	}

	joined := strings.Join(offered, ",")
	if strings.Contains(joined, "click") || strings.Contains(joined, "hover") {
		t.Errorf("switched-off tools were offered to the model: %s", joined)
	}
	if !strings.Contains(joined, "navigate") || !strings.Contains(joined, "take_snapshot") {
		t.Errorf("expected tools missing: %s", joined)
	}
	if len(model.seen) != 3 {
		t.Fatalf("tool results: %v", model.seen)
	}
	if !strings.Contains(model.seen[0], "Successfully navigated") || !strings.Contains(model.seen[1], "uid=") {
		t.Errorf("navigate/snapshot through the proxy failed: %.200q / %.200q", model.seen[0], model.seen[1])
	}
	if !strings.Contains(model.seen[2], "deny-tool-disabled") {
		t.Errorf("click should be denied as switched off, got %q", model.seen[2])
	}

	// Evidence came back inline as a real PNG.
	shots, _ := filepath.Glob(filepath.Join(dir, "evidence", s.ID, "*.webp"))
	if len(shots) != 2 {
		t.Fatalf("want before/after screenshots, got %v", shots)
	}
	img, _ := os.ReadFile(shots[0])
	if !isWebP(img) {
		t.Fatalf("screenshot is not WebP (first bytes %q)", img[:min(12, len(img))])
	}

	// Ending the session closes its browser on the bridge.
	mgr.CloseAll()
	deadline := time.Now().Add(15 * time.Second)
	for br.Active() != 0 && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
	}
	if n := br.Active(); n != 0 {
		t.Fatalf("bridge still has %d browsers after the session ended", n)
	}
}

// toolRecorder records which tools the model was offered.
type toolRecorder struct {
	inner   LLM
	offered *[]string
}

func (r *toolRecorder) Chat(ctx context.Context, msgs []llm.Message, tools []llm.Tool) (llm.Message, llm.Usage, error) {
	if tools != nil && len(*r.offered) == 0 {
		for _, t := range tools {
			*r.offered = append(*r.offered, t.Function.Name)
		}
	}
	return r.inner.Chat(ctx, msgs, tools)
}

func bridgeLog() *slog.Logger {
	if os.Getenv("BRIDGE_DEBUG") == "1" {
		return slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}
