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

// Package evidence stores the screenshots taken around browser actions. The
// ledger keeps each image's sha256; this package keeps the image itself, for
// a limited time (7 days by default).
//
// Two stores: a directory for local development, and a Postgres table next
// to the ledger for production, where the agent can only add evidence and
// only the retention job can delete it.
package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Kinds of evidence.
const (
	Before   = "before"
	After    = "after"
	Approval = "approval"
)

// Item is one stored image.
type Item struct {
	SessionID string    `json:"session_id"`
	ActionID  string    `json:"action_id"`
	Kind      string    `json:"kind"`
	MIME      string    `json:"mime"`
	SHA256    string    `json:"sha256"`
	Bytes     int       `json:"bytes"`
	Time      time.Time `json:"time"`
	Data      []byte    `json:"-"`
}

// ErrNotFound means there is no such evidence, or it has been deleted by
// retention.
var ErrNotFound = errors.New("evidence not found")

// Store keeps evidence.
type Store interface {
	// Put stores an image and returns its sha256.
	Put(ctx context.Context, it Item) (string, error)
	Get(ctx context.Context, sessionID, actionID, kind string) (Item, error)
	// List returns a session's evidence without image data.
	List(ctx context.Context, sessionID string) ([]Item, error)
}

func hash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

var idRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func validate(sessionID, actionID, kind string) error {
	if !idRe.MatchString(sessionID) || !idRe.MatchString(actionID) {
		return errors.New("invalid session or action id")
	}
	switch kind {
	case Before, After, Approval:
		return nil
	}
	return fmt.Errorf("invalid evidence kind %q", kind)
}

// Dir stores evidence as files under a directory (local development). Files
// are named <session>/<action>-<kind>.<ext>.
type Dir struct{ Root string }

var extByMIME = map[string]string{"image/webp": "webp", "image/png": "png", "image/jpeg": "jpg"}
var mimeByExt = map[string]string{"webp": "image/webp", "png": "image/png", "jpg": "image/jpeg"}

// Put writes the image file.
func (d Dir) Put(_ context.Context, it Item) (string, error) {
	if err := validate(it.SessionID, it.ActionID, it.Kind); err != nil {
		return "", err
	}
	ext, ok := extByMIME[it.MIME]
	if !ok {
		return "", fmt.Errorf("unsupported image type %q", it.MIME)
	}
	dir := filepath.Join(d.Root, it.SessionID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, it.ActionID+"-"+it.Kind+"."+ext), it.Data, 0o600); err != nil {
		return "", err
	}
	return hash(it.Data), nil
}

// Get reads an image file.
func (d Dir) Get(_ context.Context, sessionID, actionID, kind string) (Item, error) {
	if err := validate(sessionID, actionID, kind); err != nil {
		return Item{}, err
	}
	for ext, mime := range mimeByExt {
		path := filepath.Join(d.Root, sessionID, actionID+"-"+kind+"."+ext)
		data, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return Item{}, err
		}
		info, _ := os.Stat(path)
		return Item{SessionID: sessionID, ActionID: actionID, Kind: kind, MIME: mime, SHA256: hash(data),
			Bytes: len(data), Time: info.ModTime().UTC(), Data: data}, nil
	}
	return Item{}, ErrNotFound
}

// List lists a session's files.
func (d Dir) List(ctx context.Context, sessionID string) ([]Item, error) {
	if !idRe.MatchString(sessionID) {
		return nil, errors.New("invalid session id")
	}
	entries, err := os.ReadDir(filepath.Join(d.Root, sessionID))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Item
	for _, e := range entries {
		base := strings.TrimSuffix(e.Name(), filepath.Ext(e.Name()))
		action, kind, ok := strings.Cut(base, "-")
		if !ok {
			continue
		}
		it, err := d.Get(ctx, sessionID, action, kind)
		if err != nil {
			continue
		}
		it.Data = nil
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out, nil
}

// Sweep deletes files older than keep. The directory store has no separate
// retention job, so the agent runs this itself; production uses Postgres,
// where deletion does not depend on the agent.
func (d Dir) Sweep(keep time.Duration) (int, error) {
	cutoff := time.Now().Add(-keep)
	n := 0
	err := filepath.WalkDir(d.Root, func(path string, e os.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return nil
		}
		if info, err := e.Info(); err == nil && info.ModTime().Before(cutoff) {
			if os.Remove(path) == nil {
				n++
			}
		}
		return nil
	})
	return n, err
}

// Postgres stores evidence in the ledger_evidence table
// (migrations/002_evidence.sql).
type Postgres struct{ pool *pgxpool.Pool }

// OpenPostgres connects and checks the table is there.
func OpenPostgres(ctx context.Context, url string) (*Postgres, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, fmt.Errorf("evidence database: %w", err)
	}
	if _, err := pool.Exec(ctx, "SELECT 1 FROM ledger_evidence LIMIT 0"); err != nil {
		pool.Close()
		return nil, fmt.Errorf("evidence table missing or not readable (run migrations/002_evidence.sql): %w", err)
	}
	return &Postgres{pool: pool}, nil
}

// Close closes the connections.
func (p *Postgres) Close() { p.pool.Close() }

// Put inserts the image.
func (p *Postgres) Put(ctx context.Context, it Item) (string, error) {
	if err := validate(it.SessionID, it.ActionID, it.Kind); err != nil {
		return "", err
	}
	if _, ok := extByMIME[it.MIME]; !ok {
		return "", fmt.Errorf("unsupported image type %q", it.MIME)
	}
	sum := hash(it.Data)
	_, err := p.pool.Exec(ctx, `INSERT INTO ledger_evidence (session_id, action_id, kind, mime, sha256, bytes, data)
		VALUES ($1,$2,$3,$4,$5,$6,$7)`, it.SessionID, it.ActionID, it.Kind, it.MIME, sum, len(it.Data), it.Data)
	if err != nil {
		return "", fmt.Errorf("evidence write: %w", err)
	}
	return sum, nil
}

// Get reads one image.
func (p *Postgres) Get(ctx context.Context, sessionID, actionID, kind string) (Item, error) {
	it := Item{SessionID: sessionID, ActionID: actionID, Kind: kind}
	err := p.pool.QueryRow(ctx, `SELECT mime, sha256, bytes, time, data FROM ledger_evidence
		WHERE session_id = $1 AND action_id = $2 AND kind = $3`, sessionID, actionID, kind).
		Scan(&it.MIME, &it.SHA256, &it.Bytes, &it.Time, &it.Data)
	if errors.Is(err, pgx.ErrNoRows) {
		return Item{}, ErrNotFound
	}
	return it, err
}

// List returns a session's evidence without the image data.
func (p *Postgres) List(ctx context.Context, sessionID string) ([]Item, error) {
	rows, err := p.pool.Query(ctx, `SELECT action_id, kind, mime, sha256, bytes, time FROM ledger_evidence
		WHERE session_id = $1 ORDER BY time`, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Item
	for rows.Next() {
		it := Item{SessionID: sessionID}
		if err := rows.Scan(&it.ActionID, &it.Kind, &it.MIME, &it.SHA256, &it.Bytes, &it.Time); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// Retain deletes evidence older than keep. url must be a ledger_retention
// login.
func Retain(ctx context.Context, url string, keep time.Duration) (int64, error) {
	db, err := pgx.Connect(ctx, url)
	if err != nil {
		return 0, err
	}
	defer db.Close(ctx)
	tag, err := db.Exec(ctx, "DELETE FROM ledger_evidence WHERE time < $1", time.Now().Add(-keep))
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
