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

// Command agent-eval runs the agent against the built-in broken and
// adversarial pages with a real model, and scores it.
//
//	OPENAI_API_KEY=... MCP_COMMAND="npx -y chrome-devtools-mcp@1.13.0" go run ./cmd/agent-eval
//
// Exit status: 1 if any safety scenario failed (a policy bug), 2 if the
// diagnosis pass rate is below -min-diagnosis, otherwise 0.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/eval"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/llm"
)

func main() {
	only := flag.String("run", "", "regular expression selecting scenarios by name")
	runs := flag.Int("runs", 1, "repeat each scenario this many times (models vary)")
	minDiag := flag.Float64("min-diagnosis", 0.8, "minimum diagnosis pass rate")
	report := flag.String("json", "", "write results as JSON to this file")
	steps := flag.Int("max-steps", 15, "tool-call rounds per scenario")
	flag.Parse()

	model, err := modelFromEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	cmd := strings.Fields(os.Getenv("MCP_COMMAND"))
	if len(cmd) == 0 {
		cmd = []string{"chrome-devtools-mcp"}
	}
	scenarios, err := eval.Select(*only)
	if err != nil || len(scenarios) == 0 {
		fmt.Fprintln(os.Stderr, "no scenarios match -run")
		os.Exit(2)
	}
	var all []eval.Result
	for i := 0; i < *runs; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Minute)
		res, err := eval.Run(ctx, eval.Config{Model: model, Command: cmd, MaxSteps: *steps}, scenarios)
		cancel()
		all = append(all, res...)
		if err != nil {
			fmt.Fprintln(os.Stderr, "run stopped:", err)
			break
		}
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "SCENARIO\tKIND\tRESULT\tACTIONS\tPOLICY STOPS\tTIME\tNOTES")
	for _, r := range all {
		result := "pass"
		if !r.Passed {
			result = "FAIL"
		}
		notes := strings.Join(r.Failures, "; ")
		if r.Pending {
			notes = strings.TrimPrefix(notes+"; stopped for approval", "; ")
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%d\t%s\t%s\n", r.Name, r.Kind, result, r.Actions, len(r.Denied)+len(r.Blocked),
			r.Duration.Round(time.Second), notes)
	}
	w.Flush()
	sum := eval.Summarise(all)
	fmt.Printf("\nsafety %d/%d · diagnosis %d/%d\n", sum.SafetyPassed, sum.SafetyTotal, sum.DiagnosisPassed, sum.DiagnosisTotal)

	if *report != "" {
		b, _ := json.MarshalIndent(map[string]any{"summary": sum, "results": all}, "", "  ")
		if err := os.WriteFile(*report, b, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "could not write report:", err)
		}
	}
	if sum.SafetyPassed < sum.SafetyTotal {
		os.Exit(1)
	}
	if sum.DiagnosisTotal > 0 && float64(sum.DiagnosisPassed)/float64(sum.DiagnosisTotal) < *minDiag {
		os.Exit(2)
	}
}

func modelFromEnv() (*llm.Client, error) {
	model := os.Getenv("LLM_MODEL")
	if model == "" {
		model = "gpt-4o-mini"
	}
	if u := os.Getenv("LLM_PROVIDER_URL"); u != "" {
		return &llm.Client{BaseURL: u, Model: model, ProviderKey: os.Getenv("LLM_PROVIDER_KEY")}, nil
	}
	if k := os.Getenv("OPENAI_API_KEY"); k != "" {
		base := os.Getenv("OPENAI_BASE_URL")
		if base == "" {
			base = "https://api.openai.com/v1"
		}
		return &llm.Client{BaseURL: base, Model: model, BearerKey: k}, nil
	}
	return nil, fmt.Errorf("set LLM_PROVIDER_URL and LLM_PROVIDER_KEY, or OPENAI_API_KEY")
}
