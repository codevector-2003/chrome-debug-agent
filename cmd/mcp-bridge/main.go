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

// Command mcp-bridge serves chrome-devtools-mcp over streamable HTTP, one
// Chrome per MCP session, so it can be registered as an Agent Manager MCP
// server and its tools switched on or off in the console.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/bridge"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/executor"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("bridge stopped", "err", err)
		os.Exit(1)
	}
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func run(log *slog.Logger) error {
	maxSessions, err := strconv.Atoi(env("BRIDGE_MAX_SESSIONS", "3"))
	if err != nil || maxSessions <= 0 {
		return errors.New("BRIDGE_MAX_SESSIONS must be a positive integer")
	}
	timeout, err := time.ParseDuration(env("BRIDGE_SESSION_TIMEOUT", "10m"))
	if err != nil || timeout <= 0 {
		return errors.New("BRIDGE_SESSION_TIMEOUT must be a duration like 10m")
	}
	token := os.Getenv("BRIDGE_TOKEN")
	if token == "" && strings.EqualFold(env("ENVIRONMENT_TIER", "dev"), "production") {
		return errors.New("BRIDGE_TOKEN is required in production")
	}
	fsRoot := env("BRIDGE_FS_ROOT", os.TempDir())

	flags := executor.Options{
		ChromePath:     os.Getenv("CHROME_PATH"),
		ProxyServer:    os.Getenv("EGRESS_PROXY_URL"),
		ChromeArgs:     strings.Fields(os.Getenv("CHROME_EXTRA_ARGS")),
		FilesystemRoot: fsRoot,
	}.Flags()

	var hide []string
	for _, h := range strings.Split(os.Getenv("BRIDGE_HIDE_TOOLS"), ",") {
		if h = strings.TrimSpace(h); h != "" {
			hide = append(hide, h)
		}
	}

	b := bridge.New(bridge.Config{
		Command:        strings.Fields(env("MCP_COMMAND", "chrome-devtools-mcp")),
		Flags:          flags,
		MaxSessions:    maxSessions,
		SessionTimeout: timeout,
		Token:          token,
		HideTools:      hide,
		Log:            log,
	})

	srv := &http.Server{Addr: ":" + env("PORT", "8090"), Handler: b, ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("bridge listening", "addr", srv.Addr, "max_sessions", maxSessions,
		"token_required", token != "", "hidden_tools", hide)

	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}
