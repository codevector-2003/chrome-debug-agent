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

// Package session keeps per-session state: the owner, the conversation, the
// browser, the latest snapshot and the budgets used so far. Sessions live in
// memory, so a restart ends them; run one replica until sessions get sticky
// routing.
package session

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"regexp"
	"sync"
	"time"

	"github.com/codevector-2003/chrome-debug-agent/internal/executor"
	"github.com/codevector-2003/chrome-debug-agent/internal/llm"
	"github.com/codevector-2003/chrome-debug-agent/internal/policy"
	"github.com/codevector-2003/chrome-debug-agent/internal/snapshot"
)

// Session is one conversation and its browser.
type Session struct {
	ID   string
	User string
	Mode policy.Mode
	Slot int // egress proxy slot: its Chrome uses proxy port base+Slot

	busy sync.Mutex // held for the duration of one chat turn

	History  []llm.Message
	Snapshot *snapshot.Snapshot

	// Tools offered to the model and the enabled tool names, worked out
	// from the browser's tool list when the browser starts.
	Tools   []llm.Tool
	Enabled map[string]bool
	PageID  int

	Clicks   int
	HighRisk int

	// EgressSeen is the time of the last egress block already reported to
	// the model, so no block is reported twice.
	EgressSeen time.Time

	mu       sync.Mutex        // guards the fields below
	pending  *Approval         // an action waiting for the user's decision
	browser  *executor.Browser // started on first use; closed by Kill
	lastUsed time.Time
	killed   bool
}

// Approval is an action paused until the session's owner approves or
// denies it. It covers this one action only.
type Approval struct {
	ActionID string
	Code     string // short code the user types to decide in the chat
	Tool     string
	Args     map[string]any
	Element  *snapshot.Element
	Risk     string
	RuleID   string
	Reason   string
	Intent   string
	PageURL  string
	Signals  []string // page checks that raised the risk
	Visible  string   // the element's visible text, when it differs from its name

	Screenshot     []byte // the page when approval was requested
	ScreenshotMIME string
	ScreenshotSHA  string

	CreatedAt time.Time
	ExpiresAt time.Time
}

// Pending returns the action waiting for a decision, if any.
func (s *Session) Pending() *Approval {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pending
}

// SetPending replaces the pending action (nil clears it).
func (s *Session) SetPending(a *Approval) {
	s.mu.Lock()
	s.pending = a
	s.mu.Unlock()
}

// Browser returns the session's browser, or nil if it is not started.
func (s *Session) Browser() *executor.Browser {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.browser
}

// SetBrowser stores a started browser. If the session was killed meanwhile,
// the browser is closed and false is returned.
func (s *Session) SetBrowser(b *executor.Browser) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.killed {
		_ = b.Close()
		return false
	}
	s.browser = b
	return true
}

// TryAcquire claims the session for one turn. It fails if a turn is already
// running.
func (s *Session) TryAcquire() bool { return s.busy.TryLock() }

// Release ends the turn.
func (s *Session) Release() {
	s.mu.Lock()
	s.lastUsed = time.Now()
	s.mu.Unlock()
	s.busy.Unlock()
}

// Killed reports whether the session was stopped.
func (s *Session) Killed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.killed
}

func (s *Session) idleSince() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastUsed
}

func (s *Session) closeBrowser() {
	s.mu.Lock()
	b := s.browser
	s.browser = nil
	s.mu.Unlock()
	if b != nil {
		_ = b.Close()
	}
}

// Errors returned by the manager.
var (
	ErrNotFound  = errors.New("session not found")
	ErrFull      = errors.New("too many active sessions")
	ErrInvalidID = errors.New("session_id must be 1-64 letters, digits, '-' or '_'")
)

// idRe limits client-chosen session ids: they name evidence folders.
var idRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// ValidID reports whether id may name a session.
func ValidID(id string) bool { return idRe.MatchString(id) }

// Manager owns all sessions.
type Manager struct {
	mu          sync.Mutex
	sessions    map[string]*Session
	max         int
	idleTimeout time.Duration
	onClose     func(s *Session, reason string)
	stop        chan struct{}
	killed      map[string]time.Time // ids of killed sessions, which cannot be reopened
}

// NewManager starts a manager that closes sessions idle for longer than
// idleTimeout. onClose is called after a session is closed.
func NewManager(max int, idleTimeout time.Duration, onClose func(*Session, string)) *Manager {
	m := &Manager{sessions: map[string]*Session{}, max: max, idleTimeout: idleTimeout,
		onClose: onClose, stop: make(chan struct{}), killed: map[string]time.Time{}}
	go m.reap()
	return m
}

// Create starts a new session for user.
func (m *Manager) Create(user string, mode policy.Mode) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.add(newID(), user, mode)
}

// CreateWithID starts a session under an id the client chose. Agent
// Manager's chat clients pick the session id themselves and send it with the
// first message. If a live session already has the id, it is returned when
// user owns it (created is false) and ErrNotFound otherwise. A killed
// session's id cannot be reopened.
func (m *Manager) CreateWithID(id, user string, mode policy.Mode) (s *Session, created bool, err error) {
	if !ValidID(id) {
		return nil, false, ErrInvalidID
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.sessions[id]; ok {
		if s.User != user {
			return nil, false, ErrNotFound
		}
		return s, false, nil
	}
	if _, ok := m.killed[id]; ok {
		return nil, false, ErrNotFound
	}
	s, err = m.add(id, user, mode)
	return s, err == nil, err
}

// add registers a new session. Called with m.mu held.
func (m *Manager) add(id, user string, mode policy.Mode) (*Session, error) {
	if len(m.sessions) >= m.max {
		return nil, ErrFull
	}
	s := &Session{ID: id, User: user, Mode: mode, PageID: 1, lastUsed: time.Now(), Slot: m.freeSlot()}
	m.sessions[s.ID] = s
	return s, nil
}

// freeSlot returns the lowest slot no live session uses. There are at most
// max sessions, so slots run from 0 to max-1. Called with m.mu held.
func (m *Manager) freeSlot() int {
	used := map[int]bool{}
	for _, s := range m.sessions {
		used[s.Slot] = true
	}
	for i := 0; ; i++ {
		if !used[i] {
			return i
		}
	}
}

// Get returns the session if it exists and belongs to user. A session owned
// by someone else is reported as not found, so ids cannot be probed.
func (m *Manager) Get(id, user string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[id]
	if !ok || s.User != user {
		return nil, ErrNotFound
	}
	return s, nil
}

// FindPending returns the session of user whose pending action has the
// given id.
func (m *Manager) FindPending(actionID, user string) (*Session, *Approval, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sessions {
		if s.User != user {
			continue
		}
		if p := s.Pending(); p != nil && p.ActionID == actionID {
			return s, p, nil
		}
	}
	return nil, nil, ErrNotFound
}

// Kill stops a session immediately: its browser is closed even if a turn is
// running, and every later action is denied.
func (m *Manager) Kill(id, user string) error {
	s, err := m.Get(id, user)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.killed = true
	s.mu.Unlock()
	m.mu.Lock()
	for k, t := range m.killed {
		if time.Since(t) > 24*time.Hour {
			delete(m.killed, k)
		}
	}
	m.killed[id] = time.Now()
	m.mu.Unlock()
	m.remove(s, "killed")
	return nil
}

// CloseAll closes every session (on shutdown).
func (m *Manager) CloseAll() {
	close(m.stop)
	m.mu.Lock()
	all := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		all = append(all, s)
	}
	m.mu.Unlock()
	for _, s := range all {
		m.remove(s, "shutdown")
	}
}

func (m *Manager) remove(s *Session, reason string) {
	m.mu.Lock()
	_, present := m.sessions[s.ID]
	delete(m.sessions, s.ID)
	m.mu.Unlock()
	if !present {
		return
	}
	s.closeBrowser()
	if m.onClose != nil {
		m.onClose(s, reason)
	}
}

func (m *Manager) reap() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-m.stop:
			return
		case <-t.C:
		}
		m.mu.Lock()
		var idle []*Session
		for _, s := range m.sessions {
			if time.Since(s.idleSince()) > m.idleTimeout && s.TryAcquire() {
				s.busy.Unlock()
				idle = append(idle, s)
			}
		}
		m.mu.Unlock()
		for _, s := range idle {
			m.remove(s, "idle")
		}
	}
}

func newID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// NewID returns a random identifier (used for action ids).
func NewID() string { return newID() }
