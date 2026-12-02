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

// Package egress is the forward proxy every connection Chrome makes goes
// through. The harness checks the URLs the agent asks to open; the proxy
// checks everything else the page does: sub-resources, redirects, iframes,
// WebSockets, and DNS answers that change between two lookups.
//
// For every connection it resolves the host itself, refuses non-public
// addresses and numeric-IP tricks, and then dials exactly the address it
// checked. It runs as its own deployment, so a Kubernetes NetworkPolicy can
// force the agent pod through it, or embedded in the agent process (see
// ListenLocal) where extra deployments and policies cannot be added.
//
// The proxy listens on one port per session slot. Blocked requests are kept
// per slot, so the harness can tell the model which of its own requests were
// blocked (blocked_by_policy) without seeing other sessions'.
package egress

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codevector-2003/chrome-debug-agent/internal/policy"
)

// Block is one refused request.
type Block struct {
	Time   time.Time `json:"time"`
	Slot   int       `json:"slot"`
	Host   string    `json:"host"`
	Port   int       `json:"port"`
	RuleID string    `json:"rule_id"`
	Reason string    `json:"reason"`
}

// Config configures the proxy.
type Config struct {
	Resolver policy.Resolver
	// Dial connects to a checked address. nil uses a net.Dialer; tests map
	// addresses to local servers here.
	Dial         func(ctx context.Context, addr netip.AddrPort) (net.Conn, error)
	AllowedPorts []int         // default 80 and 443
	IdleTimeout  time.Duration // tunnels idle this long are closed; default 5m
	KeepBlocks   int           // blocks kept per slot; default 500
	Log          *slog.Logger
}

// Proxy is the egress proxy.
type Proxy struct {
	cfg   Config
	ports map[int]bool

	mu     sync.Mutex
	blocks map[int][]Block
}

// New creates a proxy.
func New(cfg Config) *Proxy {
	if cfg.Resolver == nil {
		cfg.Resolver = policy.DefaultResolver
	}
	if cfg.Dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second}
		cfg.Dial = func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
			return d.DialContext(ctx, "tcp", a.String())
		}
	}
	if len(cfg.AllowedPorts) == 0 {
		cfg.AllowedPorts = []int{80, 443}
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 5 * time.Minute
	}
	if cfg.KeepBlocks <= 0 {
		cfg.KeepBlocks = 500
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	p := &Proxy{cfg: cfg, ports: map[int]bool{}, blocks: map[int][]Block{}}
	for _, port := range cfg.AllowedPorts {
		p.ports[port] = true
	}
	return p
}

// Handler serves proxy requests arriving on the port of one session slot.
func (p *Proxy) Handler(slot int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			p.tunnel(w, r, slot)
			return
		}
		p.forward(w, r, slot)
	})
}

// check decides whether host:port may be reached and returns the addresses.
func (p *Proxy) check(ctx context.Context, slot int, host string, port int) ([]netip.Addr, bool) {
	if !p.ports[port] {
		p.block(slot, host, port, "hard-port", fmt.Sprintf("port %d is not allowed", port))
		return nil, false
	}
	v := policy.CheckHost(ctx, p.cfg.Resolver, host)
	if !v.OK {
		p.block(slot, host, port, v.RuleID, v.Reason)
		return nil, false
	}
	return v.Addrs, true
}

func (p *Proxy) block(slot int, host string, port int, rule, reason string) {
	b := Block{Time: time.Now().UTC(), Slot: slot, Host: host, Port: port, RuleID: rule, Reason: reason}
	p.mu.Lock()
	list := append(p.blocks[slot], b)
	if len(list) > p.cfg.KeepBlocks {
		list = list[len(list)-p.cfg.KeepBlocks:]
	}
	p.blocks[slot] = list
	p.mu.Unlock()
	p.cfg.Log.Info("egress blocked", "slot", slot, "host", host, "port", port, "rule", rule)
}

// Blocks returns the slot's blocks after since.
func (p *Proxy) Blocks(slot int, since time.Time) []Block {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []Block
	for _, b := range p.blocks[slot] {
		if b.Time.After(since) {
			out = append(out, b)
		}
	}
	return out
}

// dial connects to the first reachable checked address. The connection goes
// to an address that was checked, never to a fresh DNS answer.
func (p *Proxy) dial(ctx context.Context, addrs []netip.Addr, port int) (net.Conn, error) {
	var errs []error
	for _, a := range addrs {
		c, err := p.cfg.Dial(ctx, netip.AddrPortFrom(a, uint16(port)))
		if err == nil {
			return c, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

func refuse(w http.ResponseWriter, rule, reason string) {
	w.Header().Set("X-Egress-Policy", "blocked")
	w.Header().Set("X-Egress-Rule", rule)
	http.Error(w, "blocked_by_policy ("+rule+"): "+reason, http.StatusForbidden)
}

// tunnel handles CONNECT, used for HTTPS and WebSockets.
func (p *Proxy) tunnel(w http.ResponseWriter, r *http.Request, slot int) {
	host, portStr, err := net.SplitHostPort(r.Host)
	port, perr := strconv.Atoi(portStr)
	if err != nil || perr != nil {
		http.Error(w, "CONNECT needs host:port", http.StatusBadRequest)
		return
	}
	addrs, ok := p.check(r.Context(), slot, host, port)
	if !ok {
		refuse(w, "blocked", "the agent's network policy does not allow this destination")
		return
	}
	upstream, err := p.dial(r.Context(), addrs, port)
	if err != nil {
		http.Error(w, "could not connect", http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		upstream.Close()
		http.Error(w, "tunnelling not supported", http.StatusInternalServerError)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		upstream.Close()
		return
	}
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		client.Close()
		upstream.Close()
		return
	}
	// Bytes the client already sent after the CONNECT headers.
	if n := buf.Reader.Buffered(); n > 0 {
		pending, _ := buf.Reader.Peek(n)
		if _, err := upstream.Write(pending); err != nil {
			client.Close()
			upstream.Close()
			return
		}
	}
	p.cfg.Log.Debug("egress tunnel", "slot", slot, "host", host, "port", port)
	p.pipe(client, upstream)
}

// pipe copies both ways until either side closes or the tunnel is idle.
func (p *Proxy) pipe(a, b net.Conn) {
	var once sync.Once
	closeBoth := func() { once.Do(func() { a.Close(); b.Close() }) }
	cp := func(dst, src net.Conn) {
		defer closeBoth()
		buf := make([]byte, 32*1024)
		for {
			_ = src.SetReadDeadline(time.Now().Add(p.cfg.IdleTimeout))
			n, err := src.Read(buf)
			if n > 0 {
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	go cp(a, b)
	cp(b, a)
}

var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

// forward handles plain-HTTP proxy requests (absolute URLs).
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, slot int) {
	if !r.URL.IsAbs() || r.URL.Scheme != "http" {
		http.Error(w, "this is a forward proxy; send absolute http:// URLs or CONNECT", http.StatusBadRequest)
		return
	}
	host := r.URL.Hostname()
	port := 80
	if ps := r.URL.Port(); ps != "" {
		var err error
		if port, err = strconv.Atoi(ps); err != nil {
			http.Error(w, "bad port", http.StatusBadRequest)
			return
		}
	}
	addrs, ok := p.check(r.Context(), slot, host, port)
	if !ok {
		refuse(w, "blocked", "the agent's network policy does not allow this destination")
		return
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return p.dial(ctx, addrs, port)
		},
		ResponseHeaderTimeout: 60 * time.Second,
		DisableCompression:    true,
	}
	defer transport.CloseIdleConnections()

	out := r.Clone(r.Context())
	out.RequestURI = ""
	for _, h := range hopHeaders {
		out.Header.Del(h)
	}
	resp, err := transport.RoundTrip(out) // redirects are not followed: Chrome sees them and re-asks the proxy
	if err != nil {
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for _, h := range hopHeaders {
		resp.Header.Del(h)
	}
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// AdminHandler serves GET /v1/blocks?slot=N&since=RFC3339 for the harness
// and GET /healthz. token, when set, must be sent as a bearer token.
func (p *Proxy) AdminHandler(token string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("GET /v1/blocks", func(w http.ResponseWriter, r *http.Request) {
		if token != "" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		slot, err := strconv.Atoi(r.URL.Query().Get("slot"))
		if err != nil {
			http.Error(w, "slot is required", http.StatusBadRequest)
			return
		}
		var since time.Time
		if s := r.URL.Query().Get("since"); s != "" {
			if since, err = time.Parse(time.RFC3339Nano, s); err != nil {
				http.Error(w, "since must be RFC3339", http.StatusBadRequest)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"blocks": p.Blocks(slot, since)})
	})
	return mux
}
