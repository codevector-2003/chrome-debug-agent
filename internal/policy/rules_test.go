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

package policy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/snapshot"
)

// A team's policy for production: guarded clicks like the default, plus
// stricter rules for its own admin site.
const custom = `version: 1
rules:
  - id: allow-read
    decision: allow
    when: { class: [read] }
  - id: allow-navigate
    decision: allow
    when: { class: [navigate] }
  - id: allow-low-medium
    decision: allow
    when: { mode: [guarded], class: [interact], risk: [low, medium] }
  - id: ask-high
    decision: ask
    when: { mode: [guarded], class: [interact], risk: [high] }
  - id: ask-admin-site
    decision: ask
    reason: every click on the admin site needs approval
    when: { class: [interact], target_host: [admin.example.com] }
  - id: deny-billing-buttons
    decision: deny
    reason: never touch billing controls
    when: { role: [button], name_matches: "(?i)billing|invoice" }
  # Tries to re-allow the metadata address. Hard denials run first, so this
  # has no effect.
  - id: allow-anything
    decision: allow
    when: { target_host: ["*"] }
`

func TestCustomRules(t *testing.T) {
	dns["admin.example.com"] = []string{"93.184.215.20"}
	rs, err := ParseRules([]byte(custom), "test.yaml")
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{Allowed: []string{"example.com"}, Resolver: dns, Rules: rs}
	ctx := context.Background()
	click := func(el snapshot.Element) Action {
		return Action{Tool: "click", Class: ClassInteract, Element: &el, Risk: Classify(el)}
	}
	cases := []struct {
		name string
		a    Action
		want Decision
		rule string
	}{
		{"ordinary link", click(snapshot.Element{Role: "link", Name: "Docs", URL: "https://example.com/docs"}), Allow, "allow-low-medium"},
		{"admin link asks", click(snapshot.Element{Role: "link", Name: "Users", URL: "https://admin.example.com/users"}), Ask, "ask-admin-site"},
		{"billing button denied", click(snapshot.Element{Role: "button", Name: "Open invoice"}), Deny, "deny-billing-buttons"},
		{"metadata still denied", Action{Tool: "navigate", Class: ClassNavigate, URL: "http://169.254.169.254/"}, Deny, "hard-private-ip"},
		{"credential still denied", click(snapshot.Element{Role: "textbox", Name: "Password"}), Deny, "hard-credential-field"},
	}
	for _, c := range cases {
		got := e.Decide(ctx, ModeGuarded, c.a, Budgets{})
		if got.Decision != c.want || got.RuleID != c.rule {
			t.Errorf("%s: got %s/%s, want %s/%s", c.name, got.Decision, got.RuleID, c.want, c.rule)
		}
	}
	if got := e.Decide(ctx, ModeGuarded, Action{Tool: "take_snapshot", Class: ClassRead}, Budgets{}); got.Policy != rs.SHA256[:12] {
		t.Errorf("decisions must record the policy version, got %q", got.Policy)
	}
}

func TestBadPolicyFilesAreRejected(t *testing.T) {
	cases := map[string]string{
		"unknown field":  "version: 1\nrules:\n  - id: a1\n    decision: allow\n    when: { clas: [read] }\n",
		"unknown class":  "version: 1\nrules:\n  - id: a1\n    decision: allow\n    when: { class: [typing] }\n",
		"unknown mode":   "version: 1\nrules:\n  - id: a1\n    decision: allow\n    when: { mode: [yolo] }\n",
		"bad decision":   "version: 1\nrules:\n  - id: a1\n    decision: permit\n    when: { class: [read] }\n",
		"empty when":     "version: 1\nrules:\n  - id: a1\n    decision: allow\n    when: {}\n",
		"duplicate id":   "version: 1\nrules:\n  - id: a1\n    decision: allow\n    when: { class: [read] }\n  - id: a1\n    decision: deny\n    when: { class: [read] }\n",
		"reserved id":    "version: 1\nrules:\n  - id: hard-mine\n    decision: allow\n    when: { class: [read] }\n",
		"bad regex":      "version: 1\nrules:\n  - id: a1\n    decision: deny\n    when: { name_matches: \"(\" }\n",
		"wrong version":  "version: 2\nrules:\n  - id: a1\n    decision: allow\n    when: { class: [read] }\n",
		"no rules":       "version: 1\nrules: []\n",
		"top-level typo": "version: 1\nrule:\n  - id: a1\n",
	}
	for name, src := range cases {
		if _, err := ParseRules([]byte(src), "bad.yaml"); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestLoadRules(t *testing.T) {
	def, err := LoadRules("")
	if err != nil || def.Source != "built-in" || def.Len() != 8 {
		t.Fatalf("built-in rules: %v %+v", err, def)
	}
	path := filepath.Join(t.TempDir(), "rules.yaml")
	os.WriteFile(path, []byte(custom), 0o600)
	rs, err := LoadRules(path)
	if err != nil || rs.Source != path || rs.SHA256 == def.SHA256 {
		t.Fatalf("custom file: %v %+v", err, rs)
	}
	if _, err := LoadRules(filepath.Join(t.TempDir(), "missing.yaml")); err == nil || !strings.Contains(err.Error(), "policy file") {
		t.Fatalf("missing file: %v", err)
	}
}
