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

// Package ledger is the append-only action ledger. Every proposed action is
// recorded before it runs; if a record cannot be written, the action does not
// run. Rows are hash-chained per session so edits and deletions are visible.
//
// This build writes a local JSON Lines file (build step 1). Build step 3
// moves the same records to Postgres with an INSERT-only role and external
// anchoring of the chain heads.
package ledger

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sync"
	"time"
	"unicode/utf8"
)

// Phase is the stage of an action a record describes.
type Phase string

const (
	Proposed       Phase = "PROPOSED"
	Decided        Phase = "DECIDED"
	Completed      Phase = "COMPLETED"
	OutcomeUnknown Phase = "OUTCOME_UNKNOWN"
	SessionEvent   Phase = "SESSION"

	// Approval lifecycle of an action the policy sent to a person.
	ApprovalRequested Phase = "APPROVAL_REQUESTED"
	Approved          Phase = "APPROVED"
	Rejected          Phase = "REJECTED"
	Expired           Phase = "EXPIRED"
	Superseded        Phase = "SUPERSEDED" // the user moved on without deciding
)

// Record is one ledger row. It holds no screenshots and no page text: only
// element labels (trimmed), URLs without query or fragment, decisions and
// evidence hashes.
type Record struct {
	Seq        int64     `json:"seq"`
	Time       time.Time `json:"time"`
	SessionID  string    `json:"session_id"`
	ActionID   string    `json:"action_id,omitempty"`
	Phase      Phase     `json:"phase"`
	User       string    `json:"user,omitempty"`
	AgentID    string    `json:"agent_id,omitempty"`
	Env        string    `json:"env,omitempty"`
	Mode       string    `json:"mode,omitempty"`
	Tool       string    `json:"tool,omitempty"`
	Element    string    `json:"element,omitempty"`
	URL        string    `json:"url,omitempty"`
	URLHash    string    `json:"url_sha256,omitempty"`
	Intent     string    `json:"intent,omitempty"`
	Decision   string    `json:"decision,omitempty"`
	Approver   string    `json:"approver,omitempty"`
	RuleID     string    `json:"rule_id,omitempty"`
	Policy     string    `json:"policy,omitempty"`
	Risk       string    `json:"risk,omitempty"`
	Signals    []string  `json:"signals,omitempty"`
	Result     string    `json:"result,omitempty"`
	Error      string    `json:"error,omitempty"`
	Evidence   []string  `json:"evidence_sha256,omitempty"`
	DurationMS int64     `json:"duration_ms,omitempty"`
	PrevHash   string    `json:"prev_hash"`
	Hash       string    `json:"hash"`
}

// Store keeps ledger records. Append must not return until the record is
// durable; the caller does not run an action whose record failed.
type Store interface {
	Append(r Record) (Record, error)
	Session(sessionID string) ([]Record, error)
	Close() error
}

// sign hashes r and returns it with its hash and the exact line to store.
// The hash covers the line's bytes with the hash value blank.
func sign(r Record) (Record, []byte, error) {
	r.Hash = ""
	unsigned, err := json.Marshal(r)
	if err != nil {
		return r, nil, err
	}
	sum := sha256.Sum256(unsigned)
	r.Hash = hex.EncodeToString(sum[:])
	return r, bytes.Replace(unsigned, []byte(`"hash":""`), []byte(`"hash":"`+r.Hash+`"`), 1), nil
}

// recovery works out the records to append after a restart: actions that
// were allowed (or approved) with no COMPLETED record get OUTCOME_UNKNOWN,
// and approvals still waiting for a decision get EXPIRED, because pending
// approvals and their browsers live in memory.
func recovery(recs []Record) []Record {
	open := map[string]Record{}    // allowed or approved, not completed
	waiting := map[string]Record{} // approval requested, not decided
	var order []string
	for _, r := range recs {
		if r.ActionID == "" {
			continue
		}
		switch r.Phase {
		case Decided:
			if r.Decision == "allow" {
				open[r.ActionID] = r
				order = append(order, r.ActionID)
			}
		case ApprovalRequested:
			waiting[r.ActionID] = r
			order = append(order, r.ActionID)
		case Approved:
			delete(waiting, r.ActionID)
			open[r.ActionID] = r
		case Rejected, Expired, Superseded:
			delete(waiting, r.ActionID)
		case Completed, OutcomeUnknown:
			delete(open, r.ActionID)
			delete(waiting, r.ActionID)
		}
	}
	var out []Record
	done := map[string]bool{}
	for _, id := range order {
		if done[id] {
			continue
		}
		done[id] = true
		if r, ok := open[id]; ok {
			out = append(out, Record{SessionID: r.SessionID, ActionID: id, Phase: OutcomeUnknown,
				Tool: r.Tool, Error: "the agent stopped before recording the result"})
		} else if r, ok := waiting[id]; ok {
			out = append(out, Record{SessionID: r.SessionID, ActionID: id, Phase: Expired,
				Tool: r.Tool, Error: "the agent restarted before the user decided"})
		}
	}
	return out
}

// Ledger is the file Store: one JSON line per record. Use it for local
// development; production uses Postgres.
type Ledger struct {
	mu    sync.Mutex
	path  string
	f     *os.File
	seq   int64
	heads map[string]string // session -> last hash
	now   func() time.Time
}

// Open opens (or creates) the ledger file and appends recovery records.
func Open(path string) (*Ledger, error) {
	l := &Ledger{path: path, heads: map[string]string{}, now: time.Now}
	var recs []Record
	if _, err := os.Stat(path); err == nil {
		all, err := readAll(path)
		if err != nil {
			return nil, fmt.Errorf("ledger %s: %w", path, err)
		}
		for _, r := range all {
			l.seq = r.Seq
			l.heads[r.SessionID] = r.Hash
		}
		recs = all
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	l.f = f
	for _, r := range recovery(recs) {
		if _, err := l.Append(r); err != nil {
			return nil, err
		}
	}
	return l, nil
}

// Append chains r to its session, writes it and syncs the file.
func (l *Ledger) Append(r Record) (Record, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r.Seq = l.seq + 1
	r.Time = l.now().UTC()
	r.PrevHash = l.heads[r.SessionID]
	r, line, err := sign(r)
	if err != nil {
		return r, err
	}
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		return r, fmt.Errorf("ledger write: %w", err)
	}
	if err := l.f.Sync(); err != nil {
		return r, fmt.Errorf("ledger sync: %w", err)
	}
	l.seq = r.Seq
	l.heads[r.SessionID] = r.Hash
	return r, nil
}

// Session returns the records of one session, in order.
func (l *Ledger) Session(sessionID string) ([]Record, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	all, err := readAll(l.path)
	if err != nil {
		return nil, err
	}
	var out []Record
	for _, r := range all {
		if r.SessionID == sessionID {
			out = append(out, r)
		}
	}
	return out, nil
}

// Close closes the file.
func (l *Ledger) Close() error { return l.f.Close() }

// lineHash recomputes a record's hash from the exact bytes written to the
// file, with the hash value blanked. Hashing the bytes rather than a
// re-encoded struct keeps verification independent of the code version: a
// verifier that does not know a newer field still checks the line exactly.
func lineHash(line []byte, hash string) (string, bool) {
	signed := []byte(`"hash":"` + hash + `"`)
	if bytes.Count(line, signed) != 1 {
		return "", false
	}
	sum := sha256.Sum256(bytes.Replace(line, signed, []byte(`"hash":""`), 1))
	return hex.EncodeToString(sum[:]), true
}

type rawRecord struct {
	Record
	line []byte
}

func readRaw(path string) ([]rawRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []rawRecord
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		var r Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return nil, err
		}
		out = append(out, rawRecord{Record: r, line: append([]byte(nil), sc.Bytes()...)})
	}
	return out, sc.Err()
}

func readAll(path string) ([]Record, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Record
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
	for sc.Scan() {
		var r Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, sc.Err()
}

// Verify walks every session chain in the file and returns the first break.
func Verify(path string) error {
	all, err := readRaw(path)
	if err != nil {
		return err
	}
	heads := map[string]string{}
	for _, r := range all {
		if r.PrevHash != heads[r.SessionID] {
			return fmt.Errorf("seq %d: chain broken for session %s (a record was removed or reordered)", r.Seq, r.SessionID)
		}
		if got, ok := lineHash(r.line, r.Hash); !ok || got != r.Hash {
			return fmt.Errorf("seq %d: hash mismatch (the record was edited)", r.Seq)
		}
		heads[r.SessionID] = r.Hash
	}
	return nil
}

// RedactURL drops the query string and fragment, which often hold tokens or
// email addresses, and returns a sha256 of the full URL for correlation.
func RedactURL(raw string) (redacted, sum string) {
	if raw == "" {
		return "", ""
	}
	h := sha256.Sum256([]byte(raw))
	sum = hex.EncodeToString(h[:])
	u, err := url.Parse(raw)
	if err != nil {
		return "", sum
	}
	u.RawQuery, u.Fragment, u.RawFragment, u.User = "", "", "", nil
	return u.String(), sum
}

// Label trims an element label to 80 characters.
func Label(s string) string {
	const max = 80
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max-1]) + "…"
}
