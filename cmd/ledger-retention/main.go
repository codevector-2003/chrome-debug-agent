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

// Command ledger-retention removes evidence images older than
// EVIDENCE_RETENTION (7 days) and ledger sessions older than LEDGER_RETENTION
// (90 days), leaving a checkpoint for each session. Run it on a schedule with a
// ledger_retention login, never with the agent's credentials.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/evidence"
	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/ledger"
)

func main() {
	url := os.Getenv("RETENTION_DATABASE_URL")
	if url == "" {
		fmt.Fprintln(os.Stderr, "RETENTION_DATABASE_URL is required (a ledger_retention login)")
		os.Exit(2)
	}
	keep := 90 * 24 * time.Hour
	if v := os.Getenv("LEDGER_RETENTION"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 24*time.Hour {
			fmt.Fprintln(os.Stderr, "LEDGER_RETENTION must be a duration of at least 24h, for example 2160h (90 days)")
			os.Exit(2)
		}
		keep = d
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	evidenceKeep := 7 * 24 * time.Hour
	if v := os.Getenv("EVIDENCE_RETENTION"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Hour {
			fmt.Fprintln(os.Stderr, "EVIDENCE_RETENTION must be a duration of at least 1h, for example 168h (7 days)")
			os.Exit(2)
		}
		evidenceKeep = d
	}
	// Evidence first: images are kept for much less time than the ledger.
	n, err := evidence.Retain(ctx, url, evidenceKeep)
	if err != nil {
		fmt.Fprintln(os.Stderr, "evidence retention failed:", err)
		os.Exit(1)
	}
	fmt.Printf("removed %d evidence images older than %s\n", n, evidenceKeep)
	rep, err := ledger.Retain(ctx, url, keep)
	if err != nil {
		fmt.Fprintln(os.Stderr, "retention failed:", err)
		os.Exit(1)
	}
	fmt.Printf("removed %d sessions (%d records) older than %s\n", rep.Sessions, rep.Records, keep)
}
