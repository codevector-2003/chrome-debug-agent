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
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

//go:embed default_rules.yaml
var defaultRules []byte

// Rules is a compiled policy file.
type Rules struct {
	list   []rule
	Source string // file path, or "built-in"
	SHA256 string // hash of the file's bytes, recorded with every decision
}

// DefaultRules returns the built-in rules.
func DefaultRules() *Rules {
	r, err := ParseRules(defaultRules, "built-in")
	if err != nil {
		panic("built-in policy is invalid: " + err.Error())
	}
	return r
}

// LoadRules reads a policy file. An empty path returns the built-in rules.
func LoadRules(path string) (*Rules, error) {
	if path == "" {
		return DefaultRules(), nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy file: %w", err)
	}
	return ParseRules(b, path)
}

// Len returns the number of rules.
func (r *Rules) Len() int { return len(r.list) }

type fileFormat struct {
	Version int        `yaml:"version"`
	Rules   []fileRule `yaml:"rules"`
}

type fileRule struct {
	ID       string    `yaml:"id"`
	Decision string    `yaml:"decision"`
	Reason   string    `yaml:"reason"`
	When     fileMatch `yaml:"when"`
}

type fileMatch struct {
	Mode        []string `yaml:"mode"`
	Class       []string `yaml:"class"`
	Tool        []string `yaml:"tool"`
	Risk        []string `yaml:"risk"`
	Role        []string `yaml:"role"`
	NameMatches string   `yaml:"name_matches"`
	TargetHost  []string `yaml:"target_host"`
}

var (
	validModes     = set("observe", "ask", "guarded", "auto")
	validClasses   = set("read", "navigate", "interact", "dialog")
	validRisks     = set("low", "medium", "high")
	validDecisions = set("allow", "ask", "deny")
	idRe           = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
)

func set(vals ...string) map[string]bool {
	m := map[string]bool{}
	for _, v := range vals {
		m[v] = true
	}
	return m
}

// ParseRules validates and compiles a policy file. Unknown fields, unknown
// values, duplicate ids and bad regular expressions are errors, so a typo
// cannot silently widen the policy.
func ParseRules(b []byte, source string) (*Rules, error) {
	var f fileFormat
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("policy %s: %w", source, err)
	}
	if f.Version != 1 {
		return nil, fmt.Errorf("policy %s: version must be 1, got %d", source, f.Version)
	}
	if len(f.Rules) == 0 {
		return nil, fmt.Errorf("policy %s: no rules", source)
	}
	var errs []error
	seen := map[string]bool{}
	out := &Rules{Source: source}
	for i, fr := range f.Rules {
		where := fmt.Sprintf("policy %s: rule %d (%s)", source, i+1, fr.ID)
		if !idRe.MatchString(fr.ID) {
			errs = append(errs, fmt.Errorf("%s: id must be lowercase letters, digits and dashes", where))
		}
		if seen[fr.ID] {
			errs = append(errs, fmt.Errorf("%s: duplicate id", where))
		}
		seen[fr.ID] = true
		if !validDecisions[fr.Decision] {
			errs = append(errs, fmt.Errorf("%s: decision must be allow, ask or deny", where))
		}
		if strings.HasPrefix(fr.ID, "hard-") {
			errs = append(errs, fmt.Errorf("%s: ids starting with hard- are reserved for built-in denials", where))
		}
		m, err := compileMatch(fr.When)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", where, err))
		}
		reason := fr.Reason
		if reason == "" {
			reason = "rule " + fr.ID
		}
		out.list = append(out.list, rule{id: fr.ID, decision: Decision(fr.Decision), reason: reason, match: m})
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	out.SHA256 = hex.EncodeToString(sum[:])
	return out, nil
}

func checkValues(field string, vals []string, valid map[string]bool) error {
	for _, v := range vals {
		if !valid[v] {
			return fmt.Errorf("unknown %s %q", field, v)
		}
	}
	return nil
}

func anyOf(vals []string, v string) bool {
	if len(vals) == 0 {
		return true
	}
	for _, x := range vals {
		if x == v {
			return true
		}
	}
	return false
}

func compileMatch(fm fileMatch) (func(Mode, Action) bool, error) {
	if err := errors.Join(
		checkValues("mode", fm.Mode, validModes),
		checkValues("class", fm.Class, validClasses),
		checkValues("risk", fm.Risk, validRisks),
	); err != nil {
		return nil, err
	}
	var nameRe *regexp.Regexp
	if fm.NameMatches != "" {
		re, err := regexp.Compile(fm.NameMatches)
		if err != nil {
			return nil, fmt.Errorf("name_matches: %w", err)
		}
		nameRe = re
	}
	if len(fm.Mode)+len(fm.Class)+len(fm.Tool)+len(fm.Risk)+len(fm.Role)+len(fm.TargetHost) == 0 && nameRe == nil {
		return nil, errors.New(`"when" is empty; a rule must match something`)
	}
	return func(m Mode, a Action) bool {
		if !anyOf(fm.Mode, string(m)) || !anyOf(fm.Class, string(a.Class)) || !anyOf(fm.Tool, a.Tool) {
			return false
		}
		if len(fm.Risk) > 0 && (a.Class != ClassInteract || !anyOf(fm.Risk, string(a.Risk))) {
			return false
		}
		if len(fm.Role) > 0 && (a.Element == nil || !anyOf(fm.Role, a.Element.Role)) {
			return false
		}
		if nameRe != nil && (a.Element == nil || !nameRe.MatchString(a.Element.Name)) {
			return false
		}
		if len(fm.TargetHost) > 0 && !MatchesDomain(targetHost(a), fm.TargetHost) {
			return false
		}
		return true
	}, nil
}

// targetHost is the host an action leads to: the URL being opened, or the
// link being clicked.
func targetHost(a Action) string {
	raw := a.URL
	if raw == "" && a.Element != nil {
		raw = a.Element.URL
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}
