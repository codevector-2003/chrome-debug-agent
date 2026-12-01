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

// Package httpapi serves the Agent Manager chat contract (POST /chat,
// GET /health on port 8000) and the session governance endpoints.
package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/codevector-2003/chrome-debug-agent/internal/evidence"
	"github.com/codevector-2003/chrome-debug-agent/internal/harness"
	"github.com/codevector-2003/chrome-debug-agent/internal/ledger"
	"github.com/codevector-2003/chrome-debug-agent/internal/policy"
	"github.com/codevector-2003/chrome-debug-agent/internal/session"
)

// Server holds the HTTP handlers.
type Server struct {
	Harness        *harness.Harness
	Sessions       *session.Manager
	Ledger         ledger.Store
	Evidence       evidence.Store
	Mode           policy.Mode
	Version        string
	Policy         string // short sha256 of the active policy file
	PolicySource   string
	RequireUser    bool
	IdentityHeader string
	Log            *slog.Logger
}

// Handler returns the router.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.health)
	mux.HandleFunc("POST /chat", s.chat)
	mux.HandleFunc("POST /sessions/{id}/kill", s.kill)
	mux.HandleFunc("GET /sessions/{id}/ledger", s.sessionLedger)
	mux.HandleFunc("GET /sessions/{id}/evidence", s.listEvidence)
	mux.HandleFunc("GET /sessions/{id}/evidence/{action}/{kind}", s.getEvidence)
	mux.HandleFunc("POST /approvals/{id}", s.decide)
	mux.HandleFunc("GET /approvals/{id}/screenshot", s.approvalScreenshot)
	return mux
}

type chatRequest struct {
	Message   string `json:"message"`
	SessionID string `json:"session_id,omitempty"`
	// Mode may lower the environment's permission mode for a new session.
	Mode string `json:"mode,omitempty"`
}

type chatResponse struct {
	Response        string           `json:"response"`
	SessionID       string           `json:"session_id"`
	Mode            string           `json:"mode"`
	AgentVersion    string           `json:"agent_version"`
	PendingApproval *pendingApproval `json:"pending_approval,omitempty"`
}

// pendingApproval describes an action waiting for the caller's decision.
type pendingApproval struct {
	ActionID      string    `json:"action_id"`
	Code          string    `json:"code"`
	Tool          string    `json:"tool"`
	Element       string    `json:"element,omitempty"`
	ElementURL    string    `json:"element_url,omitempty"`
	PageURL       string    `json:"page_url,omitempty"`
	Risk          string    `json:"risk,omitempty"`
	RuleID        string    `json:"rule_id"`
	Reason        string    `json:"reason"`
	AgentIntent   string    `json:"agent_intent"`
	ExpiresAt     time.Time `json:"expires_at"`
	ScreenshotURL string    `json:"screenshot_url,omitempty"`
	DecideURL     string    `json:"decide_url"`
}

func (s *Server) respond(w http.ResponseWriter, sess *session.Session, reply string) {
	resp := chatResponse{Response: reply, SessionID: sess.ID, Mode: string(sess.Mode), AgentVersion: s.Version}
	if ap := sess.Pending(); ap != nil {
		p := &pendingApproval{ActionID: ap.ActionID, Code: ap.Code, Tool: ap.Tool, PageURL: ap.PageURL,
			Risk: ap.Risk, RuleID: ap.RuleID, Reason: ap.Reason, AgentIntent: ap.Intent, ExpiresAt: ap.ExpiresAt,
			DecideURL: "/approvals/" + ap.ActionID}
		if ap.Element != nil {
			role := ap.Element.Role
			if role == "" {
				role = "text"
			}
			p.Element = role + " \"" + ap.Element.Name + "\""
			p.ElementURL = ap.Element.URL
		}
		if len(ap.Screenshot) > 0 {
			p.ScreenshotURL = "/approvals/" + ap.ActionID + "/screenshot"
		}
		resp.PendingApproval = p
	}
	writeJSON(w, http.StatusOK, resp)
}

type decideRequest struct {
	Decision string `json:"decision"` // "approve" or "deny"
}

// decide applies the caller's decision on one of their pending actions and
// returns the agent's continued reply.
func (s *Server) decide(w http.ResponseWriter, r *http.Request) {
	user, ok := s.user(w, r)
	if !ok {
		return
	}
	var req decideRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil ||
		(req.Decision != "approve" && req.Decision != "deny") {
		writeError(w, http.StatusBadRequest, `request body must be {"decision": "approve"} or {"decision": "deny"}`)
		return
	}
	actionID := r.PathValue("id")
	sess, _, err := s.Sessions.FindPending(actionID, user)
	if err != nil {
		writeError(w, http.StatusNotFound, "no action with that id is waiting for your approval")
		return
	}
	if !sess.TryAcquire() {
		writeError(w, http.StatusConflict, "this session is already handling a message")
		return
	}
	defer sess.Release()
	reply, err := s.Harness.Resolve(r.Context(), sess, actionID, req.Decision == "approve")
	switch {
	case errors.Is(err, harness.ErrExpired):
		writeError(w, http.StatusGone, err.Error())
		return
	case errors.Is(err, harness.ErrNoPending):
		writeError(w, http.StatusNotFound, err.Error())
		return
	case err != nil:
		s.Log.Error("approval failed", "session", sess.ID, "err", err)
		writeError(w, http.StatusBadGateway, "the agent could not continue: "+err.Error())
		return
	}
	s.respond(w, sess, reply)
}

// approvalScreenshot returns the page as it looked when approval was
// requested.
func (s *Server) approvalScreenshot(w http.ResponseWriter, r *http.Request) {
	user, ok := s.user(w, r)
	if !ok {
		return
	}
	_, ap, err := s.Sessions.FindPending(r.PathValue("id"), user)
	if err != nil || len(ap.Screenshot) == 0 {
		writeError(w, http.StatusNotFound, "no screenshot for that action")
		return
	}
	w.Header().Set("Content-Type", ap.ScreenshotMIME)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(ap.Screenshot)
}

// owns reports whether user owns the session, from its ledger records. This
// works after the session has ended.
func (s *Server) owns(sessionID, user string) bool {
	recs, err := s.Ledger.Session(sessionID)
	if err != nil {
		return false
	}
	for _, rec := range recs {
		if rec.User != "" {
			return rec.User == user
		}
	}
	return false
}

// claimable reports whether user may start a session under a client-chosen
// id: no other user's records carry it, so a session that ended (for example
// after the idle timeout) stays its owner's.
func (s *Server) claimable(id, user string) bool {
	if !session.ValidID(id) {
		return true // CreateWithID refuses it with a clear error
	}
	recs, err := s.Ledger.Session(id)
	if err != nil {
		return false
	}
	for _, rec := range recs {
		if rec.User != "" && rec.User != user {
			return false
		}
	}
	return true
}

// listEvidence lists a session's screenshots (kept for EVIDENCE_RETENTION).
func (s *Server) listEvidence(w http.ResponseWriter, r *http.Request) {
	user, ok := s.user(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if s.Evidence == nil || !s.owns(id, user) {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}
	items, err := s.Evidence.List(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not read evidence")
		return
	}
	type entry struct {
		evidence.Item
		URL string `json:"url"`
	}
	out := make([]entry, 0, len(items))
	for _, it := range items {
		out = append(out, entry{Item: it, URL: "/sessions/" + id + "/evidence/" + it.ActionID + "/" + it.Kind})
	}
	writeJSON(w, http.StatusOK, map[string]any{"session_id": id, "evidence": out})
}

// getEvidence returns one screenshot.
func (s *Server) getEvidence(w http.ResponseWriter, r *http.Request) {
	user, ok := s.user(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if s.Evidence == nil || !s.owns(id, user) {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}
	it, err := s.Evidence.Get(r.Context(), id, r.PathValue("action"), r.PathValue("kind"))
	if err != nil {
		writeError(w, http.StatusNotFound, "no such evidence (it may have passed its retention period)")
		return
	}
	w.Header().Set("Content-Type", it.MIME)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Evidence-SHA256", it.SHA256)
	_, _ = w.Write(it.Data)
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": s.Version, "mode": string(s.Mode),
		"policy": s.Policy, "policy_source": s.PolicySource})
}

func (s *Server) chat(w http.ResponseWriter, r *http.Request) {
	user, ok := s.user(w, r)
	if !ok {
		return
	}
	var req chatRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "request body must be JSON: {\"message\": \"...\", \"session_id\": \"optional\"}")
		return
	}
	if strings.TrimSpace(req.Message) == "" {
		writeError(w, http.StatusBadRequest, "message is required")
		return
	}

	mode := s.Mode
	if req.Mode != "" {
		m, perr := policy.ParseMode(req.Mode)
		if perr != nil {
			writeError(w, http.StatusBadRequest, perr.Error())
			return
		}
		mode = policy.Clamp(s.Mode, m)
	}

	var sess *session.Session
	var err error
	created := false
	switch {
	case req.SessionID == "":
		sess, err = s.Sessions.Create(user, mode)
		created = err == nil
	default:
		sess, err = s.Sessions.Get(req.SessionID, user)
		if errors.Is(err, session.ErrNotFound) && s.claimable(req.SessionID, user) {
			// Agent Manager's chat clients choose the session id and send
			// it with the first message, so an unknown id starts a session
			// under that id.
			sess, created, err = s.Sessions.CreateWithID(req.SessionID, user, mode)
		}
	}
	switch {
	case errors.Is(err, session.ErrNotFound):
		writeError(w, http.StatusNotFound, "session not found; omit session_id to start a new one")
		return
	case errors.Is(err, session.ErrInvalidID):
		writeError(w, http.StatusBadRequest, err.Error())
		return
	case errors.Is(err, session.ErrFull):
		writeError(w, http.StatusTooManyRequests, "the agent is busy with other sessions; try again shortly")
		return
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if created {
		_, _ = s.Ledger.Append(ledger.Record{SessionID: sess.ID, Phase: ledger.SessionEvent, User: user,
			Mode: string(sess.Mode), Result: "CREATED"})
	}

	if !sess.TryAcquire() {
		writeError(w, http.StatusConflict, "this session is already handling a message")
		return
	}
	defer sess.Release()

	reply, err := s.Harness.Turn(r.Context(), sess, req.Message)
	if err != nil {
		s.Log.Error("chat turn failed", "session", sess.ID, "err", err)
		writeError(w, http.StatusBadGateway, "the agent could not complete the request: "+err.Error())
		return
	}
	s.respond(w, sess, reply)
}

func (s *Server) kill(w http.ResponseWriter, r *http.Request) {
	user, ok := s.user(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if err := s.Sessions.Kill(id, user); err != nil {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"session_id": id, "status": "KILLED"})
}

func (s *Server) sessionLedger(w http.ResponseWriter, r *http.Request) {
	user, ok := s.user(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	recs, err := s.Ledger.Session(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not read the ledger")
		return
	}
	// Only the owner may read a session's ledger, including after it ended.
	if !s.owns(id, user) {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"session_id": id, "records": recs})
}

// user returns the caller's identity: the "sub" claim of the JWT the API
// Platform Gateway validated and forwarded (OAuth policy with forwardToken).
// The token is not re-verified here, so the agent must only be reachable
// through the gateway.
func (s *Server) user(w http.ResponseWriter, r *http.Request) (string, bool) {
	sub := subject(r.Header.Get(s.IdentityHeader))
	if sub == "" {
		sub = subject(r.Header.Get("X-JWT-Assertion"))
	}
	if sub != "" {
		return sub, true
	}
	if s.RequireUser {
		writeError(w, http.StatusUnauthorized, "a user identity is required: call the agent through the gateway with an OAuth token")
		return "", false
	}
	return "anonymous", true
}

func subject(header string) string {
	tok := strings.TrimSpace(header)
	if len(tok) > 7 && strings.EqualFold(tok[:7], "bearer ") {
		tok = strings.TrimSpace(tok[7:])
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Sub string `json:"sub"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return ""
	}
	return claims.Sub
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
