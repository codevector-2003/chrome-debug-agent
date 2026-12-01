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

// Command egress-proxy is the forward proxy Chrome's traffic goes through.
// It listens on one port per session slot (EGRESS_BASE_PORT + slot) and
// serves the blocked-request API on EGRESS_ADMIN_PORT.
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

	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/egress"
)

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("egress proxy stopped", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	base, err1 := strconv.Atoi(env("EGRESS_BASE_PORT", "3128"))
	slots, err2 := strconv.Atoi(env("EGRESS_SLOTS", "3"))
	adminPort, err3 := strconv.Atoi(env("EGRESS_ADMIN_PORT", "3199"))
	if err := errors.Join(err1, err2, err3); err != nil || slots <= 0 || slots > 64 {
		return errors.New("EGRESS_BASE_PORT, EGRESS_SLOTS (1-64) and EGRESS_ADMIN_PORT must be numbers")
	}
	token := os.Getenv("EGRESS_ADMIN_TOKEN")
	if token == "" && strings.EqualFold(env("ENVIRONMENT_TIER", "dev"), "production") {
		return errors.New("EGRESS_ADMIN_TOKEN is required in production")
	}
	var ports []int
	for _, s := range strings.Split(env("EGRESS_ALLOWED_PORTS", "80,443"), ",") {
		p, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil || p <= 0 || p > 65535 {
			return errors.New("EGRESS_ALLOWED_PORTS must be a comma-separated list of ports")
		}
		ports = append(ports, p)
	}

	proxy := egress.New(egress.Config{AllowedPorts: ports, Log: log})
	var servers []*http.Server
	errc := make(chan error, slots+1)
	start := func(port int, h http.Handler) {
		srv := &http.Server{Addr: ":" + strconv.Itoa(port), Handler: h, ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, srv)
		go func() { errc <- srv.ListenAndServe() }()
	}
	for slot := 0; slot < slots; slot++ {
		start(base+slot, proxy.Handler(slot))
	}
	start(adminPort, proxy.AdminHandler(token))
	log.Info("egress proxy listening", "slot_ports", strconv.Itoa(base)+"-"+strconv.Itoa(base+slots-1),
		"admin_port", adminPort, "allowed_ports", ports, "admin_token_required", token != "")

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(shutdown)
	}
	return nil
}
