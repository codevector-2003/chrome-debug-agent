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
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PostgresOptions configure the Postgres store.
type PostgresOptions struct {
	URL       string // LEDGER_DATABASE_URL, a ledger_writer login
	AnchorURL string // ANCHOR_DATABASE_URL; empty uses URL
	// RecoveryWindow is how far back the store looks on start-up for actions
	// left unfinished. Sessions and approvals live in memory, so a day is
	// ample.
	RecoveryWindow time.Duration
	// AnchorInterval is how often chain heads are copied to ledger_anchors.
	AnchorInterval time.Duration
}

// Postgres is the production Store. Records are stored as the exact signed
// lines, so verification works the same as for the file store.
type Postgres struct {
	pool    *pgxpool.Pool
	anchors *pgxpool.Pool

	mu      sync.Mutex
	heads   map[string]head // session -> last record (cached)
	changed map[string]head // heads not yet anchored
	now     func() time.Time
	stop    chan struct{}
	done    chan struct{}
}

type head struct {
	SessionID string `json:"session_id"`
	Hash      string `json:"hash"`
	Seq       int64  `json:"seq"`
}

// OpenPostgres connects, checks the schema, appends recovery records and
// starts anchoring.
func OpenPostgres(ctx context.Context, o PostgresOptions) (*Postgres, error) {
	if o.RecoveryWindow <= 0 {
		o.RecoveryWindow = 24 * time.Hour
	}
	if o.AnchorInterval <= 0 {
		o.AnchorInterval = 5 * time.Minute
	}
	pool, err := pgxpool.New(ctx, o.URL)
	if err != nil {
		return nil, fmt.Errorf("ledger database: %w", err)
	}
	anchors := pool
	if o.AnchorURL != "" && o.AnchorURL != o.URL {
		if anchors, err = pgxpool.New(ctx, o.AnchorURL); err != nil {
			pool.Close()
			return nil, fmt.Errorf("anchor database: %w", err)
		}
	}
	p := &Postgres{pool: pool, anchors: anchors, heads: map[string]head{}, changed: map[string]head{},
		now: time.Now, stop: make(chan struct{}), done: make(chan struct{})}
	fail := func(err error) (*Postgres, error) {
		p.closePools()
		return nil, err
	}
	for _, q := range []struct {
		db  *pgxpool.Pool
		sql string
	}{
		{pool, "SELECT 1 FROM ledger_records LIMIT 0"},
		{anchors, "SELECT 1 FROM ledger_anchors LIMIT 0"},
	} {
		if _, err := q.db.Exec(ctx, q.sql); err != nil {
			return fail(fmt.Errorf("ledger schema missing or not readable (run migrations/001_ledger.sql and grant ledger_writer): %w", err))
		}
	}

	rows, err := pool.Query(ctx, "SELECT line FROM ledger_records WHERE time > $1 ORDER BY seq", p.now().Add(-o.RecoveryWindow))
	if err != nil {
		return fail(err)
	}
	recent, err := scanLines(rows)
	if err != nil {
		return fail(err)
	}
	for _, r := range recent {
		p.heads[r.SessionID] = head{r.SessionID, r.Hash, r.Seq}
	}
	for _, r := range recovery(recent) {
		if _, err := p.Append(r); err != nil {
			return fail(err)
		}
	}
	go p.anchorLoop(o.AnchorInterval)
	return p, nil
}

func scanLines(rows pgx.Rows) ([]Record, error) {
	defer rows.Close()
	var out []Record
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return nil, err
		}
		var r Record
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			return nil, fmt.Errorf("corrupt ledger line: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ErrChainConflict means another writer appended to the same session at the
// same time. The record was not stored.
var ErrChainConflict = errors.New("another writer extended this session's chain; record not stored")

// Append signs r and inserts it. It returns only after the row is committed.
func (p *Postgres) Append(r Record) (Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	prev, ok := p.heads[r.SessionID]
	if !ok {
		// A session not seen since start-up: continue its chain from the
		// database.
		err := p.pool.QueryRow(ctx, "SELECT hash, seq FROM ledger_records WHERE session_id = $1 ORDER BY seq DESC LIMIT 1",
			r.SessionID).Scan(&prev.Hash, &prev.Seq)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return r, fmt.Errorf("ledger read: %w", err)
		}
	}
	if err := p.pool.QueryRow(ctx, "SELECT nextval('ledger_seq')").Scan(&r.Seq); err != nil {
		return r, fmt.Errorf("ledger sequence: %w", err)
	}
	r.Time = p.now().UTC()
	r.PrevHash = prev.Hash
	r, line, err := sign(r)
	if err != nil {
		return r, err
	}
	_, err = p.pool.Exec(ctx,
		"INSERT INTO ledger_records (seq, time, session_id, action_id, phase, prev_hash, hash, line) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
		r.Seq, r.Time, r.SessionID, r.ActionID, string(r.Phase), r.PrevHash, r.Hash, string(line))
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			delete(p.heads, r.SessionID) // reload the head next time
			return r, ErrChainConflict
		}
		return r, fmt.Errorf("ledger write: %w", err)
	}
	h := head{r.SessionID, r.Hash, r.Seq}
	p.heads[r.SessionID] = h
	p.changed[r.SessionID] = h
	return r, nil
}

// Session returns one session's records in order.
func (p *Postgres) Session(sessionID string) ([]Record, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rows, err := p.pool.Query(ctx, "SELECT line FROM ledger_records WHERE session_id = $1 ORDER BY seq", sessionID)
	if err != nil {
		return nil, err
	}
	return scanLines(rows)
}

// Anchor copies the chain heads that changed since the last anchor to
// ledger_anchors. Nobody can change anchors, so a rewritten chain no longer
// contains the anchored hashes.
func (p *Postgres) Anchor(ctx context.Context) error {
	p.mu.Lock()
	if len(p.changed) == 0 {
		p.mu.Unlock()
		return nil
	}
	heads := make([]head, 0, len(p.changed))
	var through int64
	for _, h := range p.changed {
		heads = append(heads, h)
		if h.Seq > through {
			through = h.Seq
		}
	}
	p.changed = map[string]head{}
	p.mu.Unlock()

	sort.Slice(heads, func(i, j int) bool { return heads[i].Seq < heads[j].Seq })
	b, _ := json.Marshal(heads)
	if _, err := p.anchors.Exec(ctx, "INSERT INTO ledger_anchors (through_seq, heads) VALUES ($1, $2)", through, string(b)); err != nil {
		// Put them back so the next attempt includes them.
		p.mu.Lock()
		for _, h := range heads {
			if cur, ok := p.changed[h.SessionID]; !ok || cur.Seq < h.Seq {
				p.changed[h.SessionID] = h
			}
		}
		p.mu.Unlock()
		return fmt.Errorf("anchor write: %w", err)
	}
	return nil
}

func (p *Postgres) anchorLoop(every time.Duration) {
	defer close(p.done)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-p.stop:
			return
		case <-t.C:
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = p.Anchor(ctx)
			cancel()
		}
	}
}

// Close writes a final anchor and closes the connections.
func (p *Postgres) Close() error {
	close(p.stop)
	<-p.done
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := p.Anchor(ctx)
	p.closePools()
	return err
}

func (p *Postgres) closePools() {
	if p.anchors != p.pool {
		p.anchors.Close()
	}
	p.pool.Close()
}

// VerifyReport summarises a Postgres verification.
type VerifyReport struct {
	Records, Sessions, Anchors, Checkpoints, Evidence int
}

// verifyEvidence checks that every stored image still matches its sha256 and
// that the hash is the one recorded in the ledger for that action. Skipped if
// the evidence table does not exist.
func verifyEvidence(ctx context.Context, db *pgx.Conn, refs map[string]bool, rep *VerifyReport) error {
	var exists bool
	if err := db.QueryRow(ctx, "SELECT to_regclass('ledger_evidence') IS NOT NULL").Scan(&exists); err != nil || !exists {
		return err
	}
	rows, err := db.Query(ctx, `SELECT session_id, action_id, kind, sha256, encode(sha256(data), 'hex') = sha256
		FROM ledger_evidence ORDER BY time`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var sessionID, actionID, kind, sum string
		var intact bool
		if err := rows.Scan(&sessionID, &actionID, &kind, &sum, &intact); err != nil {
			return err
		}
		rep.Evidence++
		if !intact {
			return fmt.Errorf("evidence %s/%s/%s: the image no longer matches its sha256 (it was replaced)", sessionID, actionID, kind)
		}
		if !refs[sessionID+"/"+actionID+"/"+kind+":"+sum] {
			return fmt.Errorf("evidence %s/%s/%s: its sha256 is not the one recorded in the ledger for that action", sessionID, actionID, kind)
		}
	}
	return rows.Err()
}

// VerifyPostgres checks every session chain, every line's hash, and that
// every anchored head is still in its chain (or that its session was removed
// by retention, as recorded in ledger_checkpoints).
func VerifyPostgres(ctx context.Context, url, anchorURL string) (VerifyReport, error) {
	var rep VerifyReport
	db, err := pgx.Connect(ctx, url)
	if err != nil {
		return rep, err
	}
	defer db.Close(ctx)
	adb := db
	if anchorURL != "" && anchorURL != url {
		if adb, err = pgx.Connect(ctx, anchorURL); err != nil {
			return rep, err
		}
		defer adb.Close(ctx)
	}

	rows, err := db.Query(ctx, "SELECT seq, session_id, prev_hash, hash, line FROM ledger_records ORDER BY seq")
	if err != nil {
		return rep, err
	}
	last := map[string]string{}
	known := map[string]map[string]bool{} // session -> hashes in its chain
	refs := map[string]bool{}             // "session/action/kind:sha256" from ledger records
	for rows.Next() {
		var seq int64
		var sessionID, prevHash, hash, line string
		if err := rows.Scan(&seq, &sessionID, &prevHash, &hash, &line); err != nil {
			rows.Close()
			return rep, err
		}
		rep.Records++
		var r Record
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			rows.Close()
			return rep, fmt.Errorf("seq %d: corrupt line: %w", seq, err)
		}
		if r.Seq != seq || r.SessionID != sessionID || r.PrevHash != prevHash || r.Hash != hash {
			rows.Close()
			return rep, fmt.Errorf("seq %d: indexed columns do not match the signed line (the row was edited)", seq)
		}
		if prevHash != last[sessionID] {
			rows.Close()
			return rep, fmt.Errorf("seq %d: chain broken for session %s (a record was removed or reordered)", seq, sessionID)
		}
		if got, ok := lineHash([]byte(line), hash); !ok || got != hash {
			rows.Close()
			return rep, fmt.Errorf("seq %d: hash mismatch (the record was edited)", seq)
		}
		for _, e := range r.Evidence {
			refs[sessionID+"/"+r.ActionID+"/"+e] = true
		}
		last[sessionID] = hash
		if known[sessionID] == nil {
			known[sessionID] = map[string]bool{}
		}
		known[sessionID][hash] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return rep, err
	}
	rep.Sessions = len(known)

	removed := map[string]int64{} // session -> last seq removed by retention
	crows, err := db.Query(ctx, "SELECT session_id, last_seq FROM ledger_checkpoints")
	if err != nil {
		return rep, err
	}
	for crows.Next() {
		var s string
		var seq int64
		if err := crows.Scan(&s, &seq); err != nil {
			crows.Close()
			return rep, err
		}
		removed[s] = seq
		rep.Checkpoints++
	}
	crows.Close()

	if err := verifyEvidence(ctx, db, refs, &rep); err != nil {
		return rep, err
	}

	arows, err := adb.Query(ctx, "SELECT id, heads FROM ledger_anchors ORDER BY id")
	if err != nil {
		return rep, err
	}
	defer arows.Close()
	for arows.Next() {
		var id int64
		var raw string
		if err := arows.Scan(&id, &raw); err != nil {
			return rep, err
		}
		rep.Anchors++
		var heads []head
		if err := json.Unmarshal([]byte(raw), &heads); err != nil {
			return rep, fmt.Errorf("anchor %d: corrupt: %w", id, err)
		}
		for _, h := range heads {
			if seq, ok := removed[h.SessionID]; ok && h.Seq <= seq {
				continue // removed by retention
			}
			if !known[h.SessionID][h.Hash] {
				return rep, fmt.Errorf("anchor %d: session %s had record seq %d with hash %.12s…, which is no longer in its chain (history was rewritten or deleted)",
					id, h.SessionID, h.Seq, h.Hash)
			}
		}
	}
	return rep, arows.Err()
}

// RetentionReport summarises a retention run.
type RetentionReport struct {
	Sessions, Records int
}

// Retain removes whole sessions whose newest record is older than keep,
// writing a checkpoint for each so verification still accounts for anchors
// that point at them. url must be a ledger_retention login.
func Retain(ctx context.Context, url string, keep time.Duration) (RetentionReport, error) {
	var rep RetentionReport
	db, err := pgx.Connect(ctx, url)
	if err != nil {
		return rep, err
	}
	defer db.Close(ctx)
	rows, err := db.Query(ctx, `SELECT session_id, max(seq), count(*) FROM ledger_records
		GROUP BY session_id HAVING max(time) < $1`, time.Now().Add(-keep))
	if err != nil {
		return rep, err
	}
	type old struct {
		id    string
		last  int64
		count int
	}
	var sessions []old
	for rows.Next() {
		var o old
		if err := rows.Scan(&o.id, &o.last, &o.count); err != nil {
			rows.Close()
			return rep, err
		}
		sessions = append(sessions, o)
	}
	rows.Close()
	for _, o := range sessions {
		err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			var lastHash string
			if err := tx.QueryRow(ctx, "SELECT hash FROM ledger_records WHERE seq = $1", o.last).Scan(&lastHash); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "INSERT INTO ledger_checkpoints (session_id, last_seq, last_hash, records) VALUES ($1,$2,$3,$4)",
				o.id, o.last, lastHash, o.count); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, "DELETE FROM ledger_records WHERE session_id = $1", o.id)
			return err
		})
		if err != nil {
			return rep, fmt.Errorf("session %s: %w", o.id, err)
		}
		rep.Sessions++
		rep.Records += o.count
	}
	return rep, nil
}
