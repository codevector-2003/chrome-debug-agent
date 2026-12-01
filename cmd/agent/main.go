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

// Command agent runs the governed Chrome debug agent.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/config"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/egress"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/evidence"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/executor"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/harness"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/httpapi"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/ledger"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/llm"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/policy"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/session"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/telemetry"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("agent stopped", "err", err)
		os.Exit(1)
	}
}

// openLedger uses Postgres when LEDGER_DATABASE_URL is set, otherwise the
// local file (development only; production refuses to start without
// Postgres).
func openLedger(cfg config.Config) (ledger.Store, string, error) {
	if cfg.LedgerDatabaseURL != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		p, err := ledger.OpenPostgres(ctx, ledger.PostgresOptions{
			URL: cfg.LedgerDatabaseURL, AnchorURL: cfg.AnchorDatabaseURL, AnchorInterval: cfg.AnchorInterval,
		})
		return p, "postgres", err
	}
	if err := os.MkdirAll(filepath.Dir(cfg.LedgerPath), 0o700); err != nil {
		return nil, "", err
	}
	l, err := ledger.Open(cfg.LedgerPath)
	return l, "file", err
}

// openEvidence stores screenshots in Postgres next to the ledger when the
// ledger is in Postgres (deleted by the retention job), otherwise in a
// directory that the agent sweeps itself.
func openEvidence(cfg config.Config, dir string, log *slog.Logger) (evidence.Store, string, func(), error) {
	if cfg.LedgerDatabaseURL != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		p, err := evidence.OpenPostgres(ctx, cfg.LedgerDatabaseURL)
		if err != nil {
			return nil, "", nil, err
		}
		return p, "postgres", p.Close, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "", nil, err
	}
	d := evidence.Dir{Root: dir}
	stop := make(chan struct{})
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			if n, err := d.Sweep(cfg.EvidenceRetention); err != nil || n > 0 {
				log.Info("evidence swept", "deleted", n, "err", err)
			}
			select {
			case <-stop:
				return
			case <-t.C:
			}
		}
	}()
	return d, "directory", func() { close(stop) }, nil
}

func egressClient(cfg config.Config) *egress.Client {
	if cfg.EgressAdminURL == "" {
		return nil
	}
	return &egress.Client{AdminURL: cfg.EgressAdminURL, Token: cfg.EgressAdminToken}
}

func browserOptions(cfg config.Config, evidenceDir string) executor.Options {
	if cfg.MCPTransport == "proxy" {
		return executor.Options{ProxyURL: cfg.MCPProxyURL, ProxyAPIKey: cfg.MCPProxyAPIKey, ToolTimeout: cfg.ToolTimeout}
	}
	return executor.Options{
		Command:        cfg.MCPCommand,
		ChromePath:     cfg.ChromePath,
		ChromeArgs:     cfg.ChromeArgs,
		FilesystemRoot: evidenceDir,
		ToolTimeout:    cfg.ToolTimeout,
	}
}

func run(log *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	evidenceDir, err := filepath.Abs(cfg.EvidenceDir)
	if err != nil {
		return err
	}
	ev, evidenceKind, closeEvidence, err := openEvidence(cfg, evidenceDir, log)
	if err != nil {
		return err
	}
	defer closeEvidence()
	led, ledgerKind, err := openLedger(cfg)
	if err != nil {
		return err
	}
	defer led.Close()

	tcfg := telemetry.FromEnv(cfg.AgentVersion)
	shutdownTracing, tracing, err := telemetry.Setup(context.Background(), tcfg)
	if err != nil {
		return err
	}
	defer func() {
		// Flush buffered spans so the last turn is not lost on shutdown.
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := shutdownTracing(ctx); err != nil {
			log.Warn("trace flush failed", "err", err)
		}
	}()

	rules, err := policy.LoadRules(cfg.PolicyFile)
	if err != nil {
		return err // a bad policy file stops the agent instead of running with a wrong policy
	}
	engine := &policy.Engine{Allowed: cfg.AllowedDomains, Resolver: policy.DefaultResolver, Rules: rules}
	model := &llm.Client{BaseURL: cfg.LLMBaseURL, Model: cfg.LLMModel,
		ProviderKey: cfg.LLMProviderKey, BearerKey: cfg.LLMBearerKey}

	h := harness.New(harness.Config{
		MaxSteps:           cfg.MaxSteps,
		MaxClicks:          cfg.MaxClicks,
		MaxHighRisk:        cfg.MaxHighRisk,
		MaxToolOutputChars: cfg.MaxToolOutputChars,
		MaxWallTime:        cfg.MaxWallTime,
		MaxHistory:         cfg.MaxHistory,
		Evidence:           ev,
		KillSwitchFile:     cfg.KillSwitchFile,
		ApprovalTTL:        cfg.ApprovalTTL,
		Env:                cfg.Env,
		AgentID:            cfg.AgentID,
		Model:              cfg.LLMModel,
		EgressURL:          cfg.ProxyServer,
		Egress:             egressClient(cfg),
		Tracer:             telemetry.New(tcfg.TraceContent),
		Browser:            browserOptions(cfg, evidenceDir),
	}, model, engine, led, log)

	sessions := session.NewManager(cfg.MaxSessions, cfg.SessionIdleTimeout, func(s *session.Session, reason string) {
		_, _ = led.Append(ledger.Record{SessionID: s.ID, Phase: ledger.SessionEvent, User: s.User, Result: "CLOSED_" + reason})
		if pg, ok := led.(*ledger.Postgres); ok {
			// Anchor as each session ends, not only on the timer.
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if err := pg.Anchor(ctx); err != nil {
					log.Warn("anchor failed", "err", err)
				}
			}()
		}
		log.Info("session closed", "session", s.ID, "reason", reason)
	})
	defer sessions.CloseAll()

	srv := &http.Server{
		Addr: ":" + cfg.Port,
		Handler: (&httpapi.Server{
			Harness: h, Sessions: sessions, Ledger: led, Evidence: ev, Mode: cfg.Mode, Version: cfg.AgentVersion,
			Policy: rules.SHA256[:12], PolicySource: rules.Source,
			RequireUser: cfg.RequireUser, IdentityHeader: cfg.IdentityHeader, Log: log,
		}).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      cfg.MaxWallTime + 30*time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("agent listening", "port", cfg.Port, "mode", cfg.Mode, "tier", cfg.Tier,
		"allowed_domains", cfg.AllowedDomains, "model", cfg.LLMModel, "llm_via_provider", cfg.LLMProviderKey != "",
		"tracing", tracing, "trace_content", tcfg.TraceContent, "mcp_transport", cfg.MCPTransport,
		"ledger", ledgerKind, "evidence", evidenceKind, "policy", rules.Source, "policy_sha256", rules.SHA256, "policy_rules", rules.Len())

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
