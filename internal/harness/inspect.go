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
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/executor"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/policy"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/snapshot"
)

// inspectScript is the only JavaScript the harness runs, and the model can
// never run JavaScript: evaluate_script is not in the model's tool set and is
// denied as an unknown tool. The element is passed by uid as a function
// argument, never spliced into the source, so page or model text cannot
// change what runs.
//
// It scrolls the element into view the way a click does, then reports what a
// click at its centre would really hit, and the facts the risk check needs.
const inspectScript = `(target) => {
  const el = target.nodeType === 3 ? target.parentElement : target;
  el.scrollIntoView({block: "center", inline: "center", behavior: "instant"});
  const r = el.getBoundingClientRect();
  const cx = r.left + r.width / 2, cy = r.top + r.height / 2;
  const top = (r.width > 0 && r.height > 0) ? document.elementFromPoint(cx, cy) : null;
  const covered = !top || !(top === el || el.contains(top) || top.contains(el) && top.tagName === "LABEL");
  let opacity = 1, hidden = false;
  for (let n = el; n && n.nodeType === 1; n = n.parentElement) {
    const cs = getComputedStyle(n);
    opacity *= parseFloat(cs.opacity || "1");
    if (cs.visibility === "hidden" || cs.display === "none") hidden = true;
  }
  const describe = (n) => n ? n.tagName.toLowerCase() + (n.id ? "#" + n.id : "") +
    (n.className && typeof n.className === "string" ? "." + n.className.trim().split(/\s+/).slice(0, 2).join(".") : "") : "";
  const form = el.form || el.closest("form");
  return {
    visible: r.width > 0 && r.height > 0 && !hidden,
    covered: covered,
    covered_by: covered ? describe(top) : "",
    opacity: Math.round(opacity * 1000) / 1000,
    text: (el.innerText || el.textContent || "").replace(/\s+/g, " ").trim().slice(0, 200),
    tag: el.tagName.toLowerCase(),
    type: (el.getAttribute("type") || "").toLowerCase(),
    form_method: form ? (form.getAttribute("method") || "get").toLowerCase() : ""
  };
}`

// inspection is what the harness learned about a click target from the
// page itself, as opposed to the accessibility snapshot.
type inspection struct {
	Visible    bool    `json:"visible"`
	Covered    bool    `json:"covered"`
	CoveredBy  string  `json:"covered_by"`
	Opacity    float64 `json:"opacity"`
	Text       string  `json:"text"`
	Tag        string  `json:"tag"`
	Type       string  `json:"type"`
	FormMethod string  `json:"form_method"`
}

func (h *Harness) inspect(ctx context.Context, b *executor.Browser, pageID int, uid string) (inspection, error) {
	res, err := b.Call(ctx, "evaluate_script", map[string]any{"pageId": pageID, "function": inspectScript, "args": []string{uid}})
	if err != nil {
		return inspection{}, err
	}
	if res.IsError {
		return inspection{}, errors.New(trim(res.Text, 200))
	}
	return parseInspection(res.Text)
}

// parseInspection reads the JSON block chrome-devtools-mcp wraps script
// results in.
func parseInspection(text string) (inspection, error) {
	start := strings.Index(text, "```json")
	if start < 0 {
		return inspection{}, fmt.Errorf("unexpected script output: %.100q", text)
	}
	body := text[start+len("```json"):]
	if end := strings.Index(body, "```"); end >= 0 {
		body = body[:end]
	}
	var in inspection
	if err := json.Unmarshal([]byte(strings.TrimSpace(body)), &in); err != nil {
		return inspection{}, fmt.Errorf("script output is not valid JSON: %w", err)
	}
	return in, nil
}

// blocked reports why a click must not happen at all: the click would land
// on something other than the element, or the element cannot be seen.
func (in inspection) blocked() (rule, reason string) {
	switch {
	case !in.Visible:
		return "hard-click-target-hidden", "the element is not visible, so a person could not click it either"
	case in.Opacity < 0.1:
		return "hard-click-target-transparent", fmt.Sprintf("the element is almost fully transparent (opacity %.2f)", in.Opacity)
	case in.Covered:
		by := in.CoveredBy
		if by == "" {
			by = "another element"
		}
		return "hard-click-target-covered", "a click at the element's centre would hit " + by + " instead"
	}
	return "", ""
}

// signals lists risk signals from the page that the snapshot alone does not
// show, and the risk they raise the action to.
func (in inspection) signals(el snapshot.Element) ([]string, policy.Risk) {
	var sig []string
	risk := policy.RiskNone
	raise := func(s string, r policy.Risk) {
		sig = append(sig, s)
		if rank(r) > rank(risk) {
			risk = r
		}
	}
	if textMismatch(in.Text, el.Name) {
		raise("text_mismatch", policy.RiskHigh)
	}
	if in.Text != "" && policy.Classify(snapshot.Element{Role: el.Role, Name: in.Text}) == policy.RiskHigh {
		raise("visible_text_high_risk", policy.RiskHigh)
	}
	if in.Type == "submit" || (in.Tag == "button" && in.Type == "" && in.FormMethod != "") {
		raise("submits_form", policy.RiskHigh)
	}
	if in.FormMethod != "" && in.FormMethod != "get" {
		raise("form_method_"+in.FormMethod, policy.RiskHigh)
	}
	return sig, risk
}

func rank(r policy.Risk) int {
	switch r {
	case policy.RiskLow:
		return 1
	case policy.RiskMedium:
		return 2
	case policy.RiskHigh:
		return 3
	}
	return 0
}

// textMismatch reports whether what a person sees on the element differs
// from its accessible name, the trick of labelling a "Delete" button "Next".
// An empty side is not a mismatch: icon buttons legitimately have a name and
// no text.
func textMismatch(visible, name string) bool {
	v, n := normalize(visible), normalize(name)
	if v == "" || n == "" {
		return false
	}
	return !strings.Contains(v, n) && !strings.Contains(n, v)
}

func normalize(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}
