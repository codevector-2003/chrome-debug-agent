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

// Package config reads the agent's configuration from environment variables
// and refuses unsafe combinations at startup.
package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/codevector-2003/chrome-debug-agent/internal/policy"
)

// Config is the full agent configuration.
type Config struct {
	Port         string
	AgentVersion string
	Tier         string // "dev" or "production"
	Env          string // environment label recorded in the ledger
	AgentID      string

	Mode           policy.Mode
	AllowedDomains []string
	RequireUser    bool
	IdentityHeader string

	LLMBaseURL     string
	LLMProviderKey string
	LLMBearerKey   string
	LLMModel       string

	MaxSteps, MaxClicks, MaxHighRisk, MaxSessions, MaxToolOutputChars, MaxHistory int
	MaxWallTime, SessionIdleTimeout, ToolTimeout, ApprovalTTL                     time.Duration

	MCPTransport   string // "local" or "proxy"
	MCPProxyURL    string
	MCPProxyAPIKey string
	MCPCommand     []string
	ChromePath     string
	ChromeArgs     []string
	ProxyServer    string
	LedgerPath     string
	EvidenceDir    string
	KillSwitchFile string
	PolicyFile     string

	LedgerDatabaseURL string
	AnchorDatabaseURL string
	AnchorInterval    time.Duration
	EvidenceRetention time.Duration

	EgressAdminURL   string
	EgressAdminToken string
	// EgressMode is how Chrome's traffic is checked: "embedded" (a proxy in
	// this process), "external" (a separate proxy at EGRESS_PROXY_URL),
	// "bridge" (proxy transport: the mcp-bridge's own proxy applies) or "off".
	EgressMode         string
	EgressEmbeddedPort int
}

// Load reads the configuration.
func Load() (Config, error) {
	var errs []error
	c := Config{
		Port:           env("PORT", "8000"),
		AgentVersion:   env("AGENT_VERSION", "dev"),
		Tier:           strings.ToLower(env("ENVIRONMENT_TIER", "dev")),
		Env:            env("ENVIRONMENT_NAME", "default"),
		AgentID:        env("AMP_AGENT_ID", ""),
		IdentityHeader: env("IDENTITY_HEADER", "Authorization"),
		LLMModel:       env("LLM_MODEL", "gpt-4o-mini"),
		MCPCommand:     strings.Fields(env("MCP_COMMAND", "chrome-devtools-mcp")),
		ChromePath:     env("CHROME_PATH", ""),
		ChromeArgs:     strings.Fields(env("CHROME_EXTRA_ARGS", "")),
		ProxyServer:    env("EGRESS_PROXY_URL", ""),
		LedgerPath:     env("LEDGER_PATH", "./data/ledger.jsonl"),
		EvidenceDir:    env("EVIDENCE_DIR", "./data/evidence"),
		KillSwitchFile: env("KILL_SWITCH_FILE", ""),
		PolicyFile:     env("POLICY_FILE", ""),

		LedgerDatabaseURL: env("LEDGER_DATABASE_URL", ""),
		AnchorDatabaseURL: env("ANCHOR_DATABASE_URL", ""),
		EgressAdminURL:    env("EGRESS_ADMIN_URL", ""),
		EgressAdminToken:  env("EGRESS_ADMIN_TOKEN", ""),
	}

	// Browser transport. In proxy mode the agent reaches chrome-devtools-mcp
	// through an Agent Manager MCP proxy; Agent Manager injects the URL and API
	// key under the variable names chosen in the agent's MCP configuration.
	c.MCPTransport = strings.ToLower(env("MCP_TRANSPORT", "local"))
	if c.MCPTransport == "proxy" {
		urlVar := env("MCP_PROXY_URL_VAR", "CHROME_MCP_URL")
		keyVar := env("MCP_PROXY_API_KEY_VAR", "CHROME_MCP_API_KEY")
		c.MCPProxyURL = env(urlVar, "")
		c.MCPProxyAPIKey = env(keyVar, "")
		if c.MCPProxyURL == "" {
			errs = append(errs, fmt.Errorf("MCP_TRANSPORT=proxy but %s is empty: attach the MCP server to the agent in this environment", urlVar))
		}
		if c.MCPProxyAPIKey == "" {
			errs = append(errs, fmt.Errorf("MCP_TRANSPORT=proxy but %s is empty", keyVar))
		}
	} else if c.MCPTransport != "local" {
		errs = append(errs, fmt.Errorf("MCP_TRANSPORT must be local or proxy, got %q", c.MCPTransport))
	}

	mode, err := policy.ParseMode(env("PERMISSION_MODE", "guarded"))
	errs = append(errs, err)
	c.Mode = mode

	for _, d := range strings.Split(env("ALLOWED_DOMAINS", "*"), ",") {
		if d = strings.TrimSpace(d); d != "" {
			c.AllowedDomains = append(c.AllowedDomains, d)
		}
	}

	c.RequireUser = boolEnv("REQUIRE_USER", c.Tier == "production", &errs)
	c.MaxSteps = intEnv("MAX_STEPS", 15, &errs)
	c.MaxClicks = intEnv("MAX_CLICKS", 10, &errs)
	c.MaxHighRisk = intEnv("MAX_HIGH_RISK_ACTIONS", 3, &errs)
	c.MaxSessions = intEnv("MAX_SESSIONS", 3, &errs)
	c.MaxToolOutputChars = intEnv("MAX_TOOL_OUTPUT_CHARS", 8000, &errs)
	c.MaxHistory = intEnv("MAX_HISTORY_MESSAGES", 60, &errs)
	c.MaxWallTime = durEnv("MAX_WALL_TIME", 120*time.Second, &errs)
	c.SessionIdleTimeout = durEnv("SESSION_IDLE_TIMEOUT", 10*time.Minute, &errs)
	c.ToolTimeout = durEnv("TOOL_TIMEOUT", 30*time.Second, &errs)
	c.ApprovalTTL = durEnv("APPROVAL_TTL", 5*time.Minute, &errs)
	c.AnchorInterval = durEnv("ANCHOR_INTERVAL", 5*time.Minute, &errs)
	c.EvidenceRetention = durEnv("EVIDENCE_RETENTION", 7*24*time.Hour, &errs)
	c.EgressEmbeddedPort = intEnv("EGRESS_EMBEDDED_PORT", 3128, &errs)

	// Egress. A separate proxy when EGRESS_PROXY_URL is set; otherwise the
	// proxy runs inside the agent, so platforms where no extra deployment or
	// NetworkPolicy can be added (cloud Agent Manager) still get it.
	switch c.EgressMode = strings.ToLower(env("EGRESS_MODE", "")); {
	case c.MCPTransport == "proxy":
		c.EgressMode = "bridge"
	case c.EgressMode == "" && c.ProxyServer != "":
		c.EgressMode = "external"
	case c.EgressMode == "":
		c.EgressMode = "embedded"
	}

	// LLM: an Agent Manager LLM Service Provider when attached, otherwise a
	// direct OpenAI-compatible endpoint for local development.
	if u := os.Getenv("LLM_PROVIDER_URL"); u != "" {
		c.LLMBaseURL = u
		c.LLMProviderKey = os.Getenv("LLM_PROVIDER_KEY")
		if c.LLMProviderKey == "" {
			errs = append(errs, errors.New("LLM_PROVIDER_URL is set but LLM_PROVIDER_KEY is not"))
		}
	} else {
		c.LLMBaseURL = env("OPENAI_BASE_URL", "https://api.openai.com/v1")
		c.LLMBearerKey = os.Getenv("OPENAI_API_KEY")
		if c.LLMBearerKey == "" {
			errs = append(errs, errors.New("set LLM_PROVIDER_URL/LLM_PROVIDER_KEY (Agent Manager) or OPENAI_API_KEY (local)"))
		}
	}

	errs = append(errs, c.validate())
	return c, errors.Join(errs...)
}

// validate refuses combinations the design forbids.
func (c Config) validate() error {
	var errs []error
	if c.Tier != "dev" && c.Tier != "production" {
		errs = append(errs, fmt.Errorf("ENVIRONMENT_TIER must be dev or production, got %q", c.Tier))
	}
	if c.SessionIdleTimeout <= c.ApprovalTTL {
		errs = append(errs, fmt.Errorf("SESSION_IDLE_TIMEOUT (%s) must be longer than APPROVAL_TTL (%s), or a session can close while its approval is pending",
			c.SessionIdleTimeout, c.ApprovalTTL))
	}
	if len(c.AllowedDomains) == 0 {
		errs = append(errs, errors.New("ALLOWED_DOMAINS is empty"))
	}
	wildcard := false
	for _, d := range c.AllowedDomains {
		if d == "*" {
			wildcard = true
		}
	}
	if c.Tier == "production" && wildcard {
		errs = append(errs, errors.New("ALLOWED_DOMAINS=* is not allowed in production; list the domains"))
	}
	if c.Mode == policy.ModeAuto && wildcard {
		errs = append(errs, errors.New("PERMISSION_MODE=auto needs an explicit ALLOWED_DOMAINS list of test sites"))
	}
	if c.Tier == "production" && c.Mode == policy.ModeAuto {
		errs = append(errs, errors.New("PERMISSION_MODE=auto is not allowed in production"))
	}
	if c.Tier == "production" && c.LedgerDatabaseURL == "" {
		errs = append(errs, errors.New("LEDGER_DATABASE_URL is required in production; the file ledger is for local development"))
	}
	switch c.EgressMode {
	case "external":
		if c.ProxyServer == "" {
			errs = append(errs, errors.New("EGRESS_MODE=external needs EGRESS_PROXY_URL"))
		}
	case "embedded":
		if c.ProxyServer != "" {
			errs = append(errs, errors.New("EGRESS_MODE=embedded runs the proxy inside the agent; remove EGRESS_PROXY_URL, or use EGRESS_MODE=external"))
		}
		if c.EgressEmbeddedPort < 1024 || c.EgressEmbeddedPort+c.MaxSessions-1 > 65535 {
			errs = append(errs, fmt.Errorf("EGRESS_EMBEDDED_PORT must leave room for MAX_SESSIONS ports between 1024 and 65535, got %d", c.EgressEmbeddedPort))
		}
	case "off", "bridge":
	default:
		errs = append(errs, fmt.Errorf("EGRESS_MODE must be embedded, external or off, got %q", c.EgressMode))
	}
	if c.Tier == "production" && c.EgressMode == "off" {
		errs = append(errs, errors.New("EGRESS_MODE=off is not allowed in production: Chrome must reach the web only through the egress proxy"))
	}
	if c.EgressAdminURL != "" && c.EgressMode != "external" {
		errs = append(errs, errors.New("EGRESS_ADMIN_URL is only used with a separate proxy (EGRESS_PROXY_URL)"))
	}
	if c.Tier == "production" && !c.RequireUser {
		errs = append(errs, errors.New("REQUIRE_USER cannot be false in production"))
	}
	if c.MCPTransport == "local" && len(c.MCPCommand) == 0 {
		errs = append(errs, errors.New("MCP_COMMAND is empty"))
	}
	return errors.Join(errs...)
}

func env(k, def string) string {
	if v, ok := os.LookupEnv(k); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

func intEnv(k string, def int, errs *[]error) int {
	v := env(k, "")
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		*errs = append(*errs, fmt.Errorf("%s must be a positive integer, got %q", k, v))
		return def
	}
	return n
}

func durEnv(k string, def time.Duration, errs *[]error) time.Duration {
	v := env(k, "")
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		*errs = append(*errs, fmt.Errorf("%s must be a duration like 30s or 10m, got %q", k, v))
		return def
	}
	return d
}

func boolEnv(k string, def bool, errs *[]error) bool {
	v := env(k, "")
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s must be true or false, got %q", k, v))
		return def
	}
	return b
}
