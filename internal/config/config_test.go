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

package config

import (
	"strings"
	"testing"
)

// base sets the variables every case needs, for the given tier.
func base(t *testing.T, tier string) {
	t.Helper()
	for k, v := range map[string]string{
		"ENVIRONMENT_TIER": tier, "OPENAI_API_KEY": "k", "ALLOWED_DOMAINS": "example.com",
		"EGRESS_PROXY_URL": "", "EGRESS_MODE": "", "EGRESS_ADMIN_URL": "", "MCP_TRANSPORT": "",
		"LLM_PROVIDER_URL": "", "LEDGER_DATABASE_URL": "",
	} {
		t.Setenv(k, v)
	}
	if tier == "production" {
		t.Setenv("LEDGER_DATABASE_URL", "postgres://u:p@db/ledger")
	}
}

func TestEgressMode(t *testing.T) {
	cases := []struct {
		name, tier string
		env        map[string]string
		mode, err  string
	}{
		{"default is embedded", "dev", nil, "embedded", ""},
		{"embedded is accepted in production", "production", nil, "embedded", ""},
		{"a proxy URL means external", "production", map[string]string{"EGRESS_PROXY_URL": "http://egress:3128"}, "external", ""},
		{"external needs a URL", "dev", map[string]string{"EGRESS_MODE": "external"}, "", "needs EGRESS_PROXY_URL"},
		{"embedded with a URL is ambiguous", "dev", map[string]string{"EGRESS_MODE": "embedded", "EGRESS_PROXY_URL": "http://egress:3128"}, "", "remove EGRESS_PROXY_URL"},
		{"off is allowed in dev", "dev", map[string]string{"EGRESS_MODE": "off"}, "off", ""},
		{"off is refused in production", "production", map[string]string{"EGRESS_MODE": "off"}, "", "not allowed in production"},
		{"unknown mode", "dev", map[string]string{"EGRESS_MODE": "maybe"}, "", "must be embedded, external or off"},
		{"admin API only with a separate proxy", "dev", map[string]string{"EGRESS_ADMIN_URL": "http://egress:3199"}, "", "only used with a separate proxy"},
		{"proxy transport uses the bridge's proxy", "dev", map[string]string{"MCP_TRANSPORT": "proxy", "CHROME_MCP_URL": "http://mcp", "CHROME_MCP_API_KEY": "k"}, "bridge", ""},
		{"port range", "dev", map[string]string{"EGRESS_EMBEDDED_PORT": "80"}, "", "EGRESS_EMBEDDED_PORT"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base(t, tc.tier)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			c, err := Load()
			switch {
			case tc.err == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
				t.Fatalf("want error containing %q, got %v", tc.err, err)
			case tc.err == "" && c.EgressMode != tc.mode:
				t.Fatalf("mode %q, want %q", c.EgressMode, tc.mode)
			}
		})
	}
}
