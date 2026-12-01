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

// Package bridge serves chrome-devtools-mcp over streamable HTTP so it can be
// registered as an Agent Manager MCP server. chrome-devtools-mcp only speaks
// stdio; the bridge starts one chrome-devtools-mcp (and so one Chrome) per
// MCP session and forwards tool calls to it, keeping sessions isolated.
//
// The bridge is meant to sit behind the Agent Manager gateway, which
// authenticates the agent and enforces the tools switched on or off in the
// console. The bridge adds its own checks: an optional shared token, a
// session limit, the chrome-devtools-mcp hardening flags, and refusal of
// arguments that would run scripts or write files.
package bridge

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Config configures the bridge.
type Config struct {
	Command     []string // chrome-devtools-mcp command
	Flags       []string // chrome-devtools-mcp flags (executor.Options.Flags)
	MaxSessions int
	// SessionTimeout closes MCP sessions that are idle this long, which also
	// closes their Chrome.
	SessionTimeout time.Duration
	// Token, when set, must be sent as "Authorization: Bearer <token>" or
	// "X-API-Key: <token>". Configure it as the upstream credential of the
	// Agent Manager MCP server.
	Token string
	// HideTools are never offered, whatever the console allows.
	HideTools []string
	Log       *slog.Logger
}

// refusedArgs would run JavaScript in the page or write files on the bridge.
var refusedArgs = map[string]bool{
	"initScript": true, "filePath": true, "requestFilePath": true,
	"responseFilePath": true, "filePaths": true, "promptText": true,
}

// Bridge is an http.Handler.
type Bridge struct {
	cfg     Config
	handler http.Handler

	setup  sync.Once
	server *mcp.Server // shared by all sessions; tools forward per session
	err    error

	mu       sync.Mutex
	browsers map[*mcp.ServerSession]*mcp.ClientSession
}

// New creates a bridge.
func New(cfg Config) *Bridge {
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = 3
	}
	if cfg.SessionTimeout <= 0 {
		cfg.SessionTimeout = 10 * time.Minute
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	b := &Bridge{cfg: cfg, browsers: map[*mcp.ServerSession]*mcp.ClientSession{}}
	b.handler = mcp.NewStreamableHTTPHandler(b.getServer, &mcp.StreamableHTTPOptions{
		SessionTimeout: cfg.SessionTimeout,
		// The bridge is reached through the gateway, not from a browser on
		// localhost; the shared token is the access control.
		DisableLocalhostProtection: true,
	})
	return b
}

// Active returns the number of running browsers.
func (b *Bridge) Active() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.browsers)
}

// ServeHTTP checks the token, then serves MCP.
func (b *Bridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"status":"ok","active_sessions":%d}`, b.Active())
		return
	}
	if b.cfg.Token != "" && !b.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	b.handler.ServeHTTP(w, r)
}

func (b *Bridge) authorized(r *http.Request) bool {
	got := r.Header.Get("X-API-Key")
	if a := r.Header.Get("Authorization"); len(a) > 7 && strings.EqualFold(a[:7], "bearer ") {
		got = strings.TrimSpace(a[7:])
	}
	return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(b.cfg.Token)) == 1
}

// getServer returns the shared server. The SDK may call it for any request
// that has no session yet, so it must not start a browser.
func (b *Bridge) getServer(*http.Request) *mcp.Server {
	b.setup.Do(func() { b.server, b.err = b.buildServer() })
	if b.err != nil {
		b.cfg.Log.Error("bridge not ready", "err", b.err)
		return nil
	}
	return b.server
}

// buildServer reads chrome-devtools-mcp's tool list once, from a
// short-lived instance, and registers a forwarding handler for each tool.
func (b *Bridge) buildServer() (*mcp.Server, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	probe, err := b.startChild(ctx)
	if err != nil {
		return nil, fmt.Errorf("start chrome-devtools-mcp: %w", err)
	}
	defer probe.Close()
	tools, err := probe.ListTools(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("list tools: %w", err)
	}
	hidden := map[string]bool{}
	for _, h := range b.cfg.HideTools {
		hidden[strings.TrimSpace(h)] = true
	}
	srv := mcp.NewServer(&mcp.Implementation{Name: "chrome-devtools-bridge", Version: "0.1.0"}, nil)
	n := 0
	for _, t := range tools.Tools {
		if hidden[t.Name] {
			continue
		}
		srv.AddTool(t, b.forward(t.Name))
		n++
	}
	b.cfg.Log.Info("bridge ready", "tools", n, "hidden", len(tools.Tools)-n)
	return srv, nil
}

// browser returns the session's chrome-devtools-mcp, starting it on first
// use. It is closed when the MCP session ends or times out.
func (b *Bridge) browser(ctx context.Context, ss *mcp.ServerSession) (*mcp.ClientSession, error) {
	b.mu.Lock()
	if c, ok := b.browsers[ss]; ok {
		b.mu.Unlock()
		return c, nil
	}
	if len(b.browsers) >= b.cfg.MaxSessions {
		b.mu.Unlock()
		return nil, fmt.Errorf("the bridge is busy: %d browsers already running", b.cfg.MaxSessions)
	}
	b.mu.Unlock()

	sctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	c, err := b.startChild(sctx)
	if err != nil {
		return nil, err
	}

	b.mu.Lock()
	if existing, ok := b.browsers[ss]; ok { // a concurrent call won the race
		b.mu.Unlock()
		_ = c.Close()
		return existing, nil
	}
	if len(b.browsers) >= b.cfg.MaxSessions {
		b.mu.Unlock()
		_ = c.Close()
		return nil, fmt.Errorf("the bridge is busy: %d browsers already running", b.cfg.MaxSessions)
	}
	b.browsers[ss] = c
	n := len(b.browsers)
	b.mu.Unlock()
	b.cfg.Log.Info("browser started", "active", n)

	go func() {
		_ = ss.Wait() // returns when the session closes or times out
		b.mu.Lock()
		delete(b.browsers, ss)
		n := len(b.browsers)
		b.mu.Unlock()
		_ = c.Close()
		b.cfg.Log.Info("browser closed", "active", n)
	}()
	return c, nil
}

func (b *Bridge) forward(name string) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args := map[string]any{}
		if len(req.Params.Arguments) > 0 {
			if err := json.Unmarshal(req.Params.Arguments, &args); err != nil {
				return errorResult("arguments must be a JSON object"), nil
			}
		}
		for k := range args {
			if refusedArgs[k] {
				return errorResult(fmt.Sprintf("refused by the bridge: argument %q is not allowed", k)), nil
			}
		}
		c, err := b.browser(ctx, req.Session)
		if err != nil {
			return errorResult(err.Error()), nil
		}
		return c.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	}
}

func errorResult(msg string) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: msg}}}
}

func (b *Bridge) startChild(ctx context.Context) (*mcp.ClientSession, error) {
	if len(b.cfg.Command) == 0 {
		return nil, fmt.Errorf("no chrome-devtools-mcp command configured")
	}
	cmd := exec.Command(b.cfg.Command[0], append(append([]string{}, b.cfg.Command[1:]...), b.cfg.Flags...)...)
	cmd.Stderr = os.Stderr
	client := mcp.NewClient(&mcp.Implementation{Name: "chrome-devtools-bridge", Version: "0.1.0"}, nil)
	return client.Connect(ctx, &mcp.CommandTransport{Command: cmd, TerminateDuration: 3 * time.Second}, nil)
}
