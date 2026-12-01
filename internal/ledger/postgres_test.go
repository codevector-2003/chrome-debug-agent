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

package ledger

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/wso2/agent-manager/samples/chrome-debug-agent/internal/evidence"
)

// testDB creates a fresh database with the ledger schema and returns URLs
// for the admin (owner), the agent (ledger_writer) and retention roles.
// Set LEDGER_TEST_ADMIN_URL to a superuser URL, for example
// postgres://postgres:admin@localhost:15432/postgres?sslmode=disable
func testDB(t *testing.T) (admin, writer, retention string) {
	t.Helper()
	base := os.Getenv("LEDGER_TEST_ADMIN_URL")
	if base == "" {
		t.Skip("set LEDGER_TEST_ADMIN_URL to run Postgres ledger tests")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	name := fmt.Sprintf("ledger_test_%d", time.Now().UnixNano())
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='ledger_writer') THEN CREATE ROLE ledger_writer NOLOGIN; END IF;
		 IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='ledger_retention') THEN CREATE ROLE ledger_retention NOLOGIN; END IF;
		 IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='test_agent') THEN CREATE ROLE test_agent LOGIN PASSWORD 'agent' IN ROLE ledger_writer; END IF;
		 IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='test_retention') THEN CREATE ROLE test_retention LOGIN PASSWORD 'retention' IN ROLE ledger_retention; END IF; END $$`,
	} {
		if _, err := conn.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		c, err := pgx.Connect(context.Background(), base)
		if err == nil {
			_, _ = c.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
			c.Close(context.Background())
		}
	})

	u, _ := url.Parse(base)
	u.Path = "/" + name
	admin = u.String()
	ac, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	defer ac.Close(ctx)
	for _, m := range []string{"001_ledger.sql", "002_evidence.sql"} {
		sql, err := os.ReadFile("../../migrations/" + m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ac.Exec(ctx, string(sql)); err != nil {
			t.Fatalf("migration %s: %v", m, err)
		}
	}
	u.User = url.UserPassword("test_agent", "agent")
	writer = u.String()
	u.User = url.UserPassword("test_retention", "retention")
	retention = u.String()
	return admin, writer, retention
}

func exec(t *testing.T, dbURL, sql string, args ...any) error {
	t.Helper()
	ctx := context.Background()
	c, err := pgx.Connect(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	_, err = c.Exec(ctx, sql, args...)
	return err
}

func TestPostgresAppendAndVerify(t *testing.T) {
	_, writer, _ := testDB(t)
	ctx := context.Background()
	p, err := OpenPostgres(ctx, PostgresOptions{URL: writer})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"a", "b", "a", "b", "a"} {
		if _, err := p.Append(Record{SessionID: s, ActionID: "x-" + s, Phase: Proposed, Tool: "click"}); err != nil {
			t.Fatal(err)
		}
	}
	recs, _ := p.Session("a")
	if len(recs) != 3 || recs[1].PrevHash != recs[0].Hash || recs[2].PrevHash != recs[1].Hash {
		t.Fatalf("session a chain: %+v", recs)
	}
	if err := p.Close(); err != nil { // writes the final anchor
		t.Fatal(err)
	}
	rep, err := VerifyPostgres(ctx, writer, "")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Records != 5 || rep.Sessions != 2 || rep.Anchors != 1 {
		t.Fatalf("report: %+v", rep)
	}
}

func TestPostgresProtections(t *testing.T) {
	admin, writer, _ := testDB(t)
	p, _ := OpenPostgres(context.Background(), PostgresOptions{URL: writer})
	p.Append(Record{SessionID: "s", Phase: Proposed})
	p.Close()

	for _, q := range []string{
		"UPDATE ledger_records SET phase = 'COMPLETED'",
		"DELETE FROM ledger_records",
		"TRUNCATE ledger_records",
		"DELETE FROM ledger_anchors",
	} {
		if err := exec(t, writer, q); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("agent role: %q should be refused, got %v", q, err)
		}
		// Even the owner is stopped by the triggers.
		if err := exec(t, admin, q); err == nil || !strings.Contains(err.Error(), "not allowed") && !strings.Contains(err.Error(), "cannot be") {
			t.Errorf("owner: %q should be refused, got %v", q, err)
		}
	}
}

func TestPostgresRewriteIsCaughtByAnchors(t *testing.T) {
	admin, writer, _ := testDB(t)
	ctx := context.Background()
	p, _ := OpenPostgres(ctx, PostgresOptions{URL: writer})
	p.Append(Record{SessionID: "s", ActionID: "a1", Phase: Decided, Decision: "deny", Tool: "click"})
	p.Append(Record{SessionID: "s", ActionID: "a1", Phase: Completed})
	p.Close()

	// An attacker with owner access disables the triggers and replaces the
	// session with a rebuilt chain that is internally consistent.
	if err := exec(t, admin, "ALTER TABLE ledger_records DISABLE TRIGGER USER"); err != nil {
		t.Fatal(err)
	}
	exec(t, admin, "DELETE FROM ledger_records WHERE session_id = 's'")
	prev := ""
	for i, phase := range []Phase{Decided, Completed} {
		r, line, _ := sign(Record{Seq: int64(100 + i), Time: time.Now().UTC(), SessionID: "s", ActionID: "a1",
			Phase: phase, Decision: "allow", Tool: "click", PrevHash: prev})
		if err := exec(t, admin, "INSERT INTO ledger_records (seq,time,session_id,action_id,phase,prev_hash,hash,line) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
			r.Seq, r.Time, r.SessionID, r.ActionID, string(r.Phase), r.PrevHash, r.Hash, string(line)); err != nil {
			t.Fatal(err)
		}
		prev = r.Hash
	}
	exec(t, admin, "ALTER TABLE ledger_records ENABLE TRIGGER USER")

	_, err := VerifyPostgres(ctx, admin, "")
	if err == nil || !strings.Contains(err.Error(), "no longer in its chain") {
		t.Fatalf("a rewritten chain must be caught by the anchors, got %v", err)
	}
}

func TestPostgresRecovery(t *testing.T) {
	_, writer, _ := testDB(t)
	ctx := context.Background()
	p, _ := OpenPostgres(ctx, PostgresOptions{URL: writer})
	p.Append(Record{SessionID: "s", ActionID: "ran", Phase: Decided, Decision: "allow", Tool: "click"})
	p.Append(Record{SessionID: "s", ActionID: "waiting", Phase: ApprovalRequested, Tool: "click"})
	p.Append(Record{SessionID: "s", ActionID: "done", Phase: Decided, Decision: "allow", Tool: "navigate"})
	p.Append(Record{SessionID: "s", ActionID: "done", Phase: Completed})
	p.Close()

	p2, err := OpenPostgres(ctx, PostgresOptions{URL: writer})
	if err != nil {
		t.Fatal(err)
	}
	defer p2.Close()
	recs, _ := p2.Session("s")
	got := map[string]Phase{}
	for _, r := range recs[4:] {
		got[r.ActionID] = r.Phase
	}
	if len(got) != 2 || got["ran"] != OutcomeUnknown || got["waiting"] != Expired {
		t.Fatalf("recovery records: %v", got)
	}
	if _, err := VerifyPostgres(ctx, writer, ""); err != nil {
		t.Fatal(err)
	}
}

func TestPostgresTwoWritersCannotFork(t *testing.T) {
	_, writer, _ := testDB(t)
	ctx := context.Background()
	p1, _ := OpenPostgres(ctx, PostgresOptions{URL: writer})
	defer p1.Close()
	p1.Append(Record{SessionID: "s", Phase: Proposed})
	p2, _ := OpenPostgres(ctx, PostgresOptions{URL: writer})
	defer p2.Close()
	if _, err := p2.Append(Record{SessionID: "s", Phase: Decided}); err != nil {
		t.Fatal(err)
	}
	// p1 still believes its record is the head.
	if _, err := p1.Append(Record{SessionID: "s", Phase: Completed}); !errors.Is(err, ErrChainConflict) {
		t.Fatalf("want ErrChainConflict, got %v", err)
	}
	// After the conflict p1 reloads the head and can continue.
	if _, err := p1.Append(Record{SessionID: "s", Phase: Completed}); err != nil {
		t.Fatalf("after reload: %v", err)
	}
	if _, err := VerifyPostgres(ctx, writer, ""); err != nil {
		t.Fatal(err)
	}
}

func TestPostgresRetention(t *testing.T) {
	_, writer, retention := testDB(t)
	ctx := context.Background()
	p, _ := OpenPostgres(ctx, PostgresOptions{URL: writer})
	p.now = func() time.Time { return time.Now().Add(-100 * 24 * time.Hour) }
	p.Append(Record{SessionID: "old", Phase: Proposed})
	p.Append(Record{SessionID: "old", Phase: Completed})
	p.Anchor(ctx) // the anchor points at the old session
	p.now = time.Now
	p.Append(Record{SessionID: "new", Phase: Proposed})
	p.Close()

	if _, err := Retain(ctx, writer, 90*24*time.Hour); err == nil {
		t.Fatal("the agent role must not be able to run retention")
	}
	rep, err := Retain(ctx, retention, 90*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Sessions != 1 || rep.Records != 2 {
		t.Fatalf("retention: %+v", rep)
	}
	vrep, err := VerifyPostgres(ctx, writer, "")
	if err != nil {
		t.Fatalf("verification must account for removed sessions: %v", err)
	}
	if vrep.Sessions != 1 || vrep.Checkpoints != 1 {
		t.Fatalf("verify: %+v", vrep)
	}
}

func TestPostgresEvidence(t *testing.T) {
	admin, writer, retention := testDB(t)
	ctx := context.Background()
	led, _ := OpenPostgres(ctx, PostgresOptions{URL: writer})
	ev, err := evidence.OpenPostgres(ctx, writer)
	if err != nil {
		t.Fatal(err)
	}
	defer ev.Close()

	img := []byte("RIFF\x00\x00\x00\x00WEBPVP8 before")
	sum, err := ev.Put(ctx, evidence.Item{SessionID: "s", ActionID: "a1", Kind: evidence.Before, MIME: "image/webp", Data: img})
	if err != nil {
		t.Fatal(err)
	}
	led.Append(Record{SessionID: "s", ActionID: "a1", Phase: Completed, Evidence: []string{"before:" + sum}})
	led.Close()

	got, err := ev.Get(ctx, "s", "a1", evidence.Before)
	if err != nil || string(got.Data) != string(img) || got.Bytes != len(img) {
		t.Fatalf("get: %+v %v", got, err)
	}
	rep, err := VerifyPostgres(ctx, writer, "")
	if err != nil || rep.Evidence != 1 {
		t.Fatalf("verify: %+v %v", rep, err)
	}

	// Neither the agent nor the owner can delete or replace evidence.
	for _, q := range []string{"DELETE FROM ledger_evidence", "UPDATE ledger_evidence SET data = 'x'"} {
		if err := exec(t, writer, q); err == nil {
			t.Errorf("agent: %q should be refused", q)
		}
		if err := exec(t, admin, q); err == nil {
			t.Errorf("owner: %q should be refused", q)
		}
	}

	// An image swapped behind the triggers' back is caught.
	exec(t, admin, "ALTER TABLE ledger_evidence DISABLE TRIGGER USER")
	exec(t, admin, "UPDATE ledger_evidence SET data = 'tampered'")
	if _, err := VerifyPostgres(ctx, admin, ""); err == nil || !strings.Contains(err.Error(), "no longer matches") {
		t.Fatalf("a replaced image must be caught, got %v", err)
	}
	// So is a consistent replacement whose hash is not the one in the ledger.
	exec(t, admin, "UPDATE ledger_evidence SET sha256 = encode(sha256(data), 'hex')")
	exec(t, admin, "ALTER TABLE ledger_evidence ENABLE TRIGGER USER")
	if _, err := VerifyPostgres(ctx, admin, ""); err == nil || !strings.Contains(err.Error(), "not the one recorded in the ledger") {
		t.Fatalf("a re-hashed replacement must be caught, got %v", err)
	}

	// Retention removes old evidence; the agent cannot.
	exec(t, admin, "ALTER TABLE ledger_evidence DISABLE TRIGGER USER")
	exec(t, admin, "UPDATE ledger_evidence SET time = now() - interval '8 days'")
	exec(t, admin, "ALTER TABLE ledger_evidence ENABLE TRIGGER USER")
	if _, err := evidence.Retain(ctx, writer, 7*24*time.Hour); err == nil {
		t.Fatal("the agent role must not be able to delete evidence")
	}
	if n, err := evidence.Retain(ctx, retention, 7*24*time.Hour); err != nil || n != 1 {
		t.Fatalf("retention: %d %v", n, err)
	}
	if _, err := ev.Get(ctx, "s", "a1", evidence.Before); !errors.Is(err, evidence.ErrNotFound) {
		t.Fatalf("after retention: %v", err)
	}
	// The ledger still verifies after its evidence is gone.
	if _, err := VerifyPostgres(ctx, writer, ""); err != nil {
		t.Fatalf("verify after evidence retention: %v", err)
	}
}
