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

// Command ledger-verify checks the action ledger: every session's hash
// chain, every record's hash and, for Postgres, every anchored chain head.
//
//	ledger-verify ./data/ledger.jsonl
//	ledger-verify postgres://user:pass@host/db [anchor-database-url]
package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/ledger"
)

func main() {
	if len(os.Args) < 2 || len(os.Args) > 3 {
		fmt.Fprintln(os.Stderr, "usage: ledger-verify <ledger.jsonl | postgres://...> [anchor-database-url]")
		os.Exit(2)
	}
	target := os.Args[1]
	if strings.HasPrefix(target, "postgres://") || strings.HasPrefix(target, "postgresql://") {
		anchors := os.Getenv("ANCHOR_DATABASE_URL")
		if len(os.Args) == 3 {
			anchors = os.Args[2]
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		rep, err := ledger.VerifyPostgres(ctx, target, anchors)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ledger verification FAILED:", err)
			os.Exit(1)
		}
		fmt.Printf("ledger OK: %d records in %d sessions, %d anchors checked, %d evidence images match the ledger, %d sessions removed by retention\n",
			rep.Records, rep.Sessions, rep.Anchors, rep.Evidence, rep.Checkpoints)
		return
	}
	if err := ledger.Verify(target); err != nil {
		fmt.Fprintln(os.Stderr, "ledger verification FAILED:", err)
		os.Exit(1)
	}
	fmt.Println("ledger OK: every session chain is intact")
}
