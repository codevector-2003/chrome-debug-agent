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

package egress

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

type fakeDNS map[string][]string

func (f fakeDNS) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	ips, ok := f[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	var out []netip.Addr
	for _, s := range ips {
		out = append(out, netip.MustParseAddr(s))
	}
	return out, nil
}

const publicIP = "93.184.215.40"

// setup starts an HTTP and an HTTPS upstream and a proxy whose "public"
// address leads to them.
func setup(t *testing.T) (*Proxy, *httptest.Server) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "hello") })
	mux.HandleFunc("/to-private", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://bad.test/secret", http.StatusFound)
	})
	plain := httptest.NewServer(mux)
	secure := httptest.NewTLSServer(mux)
	t.Cleanup(plain.Close)
	t.Cleanup(secure.Close)
	targets := map[uint16]string{80: plain.Listener.Addr().String(), 443: secure.Listener.Addr().String()}

	p := New(Config{
		Resolver: fakeDNS{
			"good.test":  {publicIP},
			"bad.test":   {"10.0.0.5"},
			"mixed.test": {publicIP, "192.168.1.9"},
		},
		Dial: func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
			if a.Addr().String() != publicIP {
				return nil, fmt.Errorf("test dialer: unexpected address %s", a)
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", targets[a.Port()])
		},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	srv := httptest.NewServer(p.Handler(0))
	t.Cleanup(srv.Close)
	return p, srv
}

func client(proxyURL string) *http.Client {
	u, _ := url.Parse(proxyURL)
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(u), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
}

func TestProxyAllowsPublicAndBlocksTheRest(t *testing.T) {
	p, srv := setup(t)
	c := client(srv.URL)

	for _, u := range []string{"http://good.test/ok", "https://good.test/ok"} {
		resp, err := c.Get(u)
		if err != nil {
			t.Fatalf("%s: %v", u, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != "hello" {
			t.Fatalf("%s: %d %q", u, resp.StatusCode, body)
		}
	}

	cases := []struct{ url, rule string }{
		{"http://bad.test/", "hard-private-ip"},
		{"https://bad.test/", "hard-private-ip"},
		{"https://mixed.test/", "hard-private-ip"},
		{"http://169.254.169.254/latest/meta-data/", "hard-private-ip"},
		{"http://2130706433/", "hard-numeric-host"},
		{"http://db.internal/", "hard-private-host"},
		{"http://good.test:22/", "hard-port"},
		{"http://nowhere.test/", "hard-dns-failed"},
		{"http://good.test/to-private", "hard-private-ip"}, // the redirect target is checked too
	}
	for _, tc := range cases {
		before := time.Now()
		resp, err := c.Get(tc.url)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Errorf("%s: want 403, got %d", tc.url, resp.StatusCode)
			}
		} // CONNECT refusals surface as client errors
		blocks := p.Blocks(0, before)
		if len(blocks) == 0 || blocks[len(blocks)-1].RuleID != tc.rule {
			t.Errorf("%s: blocks %+v, want rule %s", tc.url, blocks, tc.rule)
		}
	}
	if len(p.Blocks(1, time.Time{})) != 0 {
		t.Error("blocks of slot 0 must not show up for slot 1")
	}
}

func TestAdminAPI(t *testing.T) {
	p, srv := setup(t)
	before := time.Now()
	resp, _ := client(srv.URL).Get("http://bad.test/")
	if resp != nil {
		resp.Body.Close()
	}
	admin := httptest.NewServer(p.AdminHandler("secret"))
	defer admin.Close()

	if _, err := (&Client{AdminURL: admin.URL, Token: "wrong"}).Since(context.Background(), 0, before); err == nil {
		t.Fatal("a wrong token must be refused")
	}
	blocks, err := (&Client{AdminURL: admin.URL, Token: "secret"}).Since(context.Background(), 0, before)
	if err != nil || len(blocks) != 1 || blocks[0].Host != "bad.test" {
		t.Fatalf("blocks: %+v %v", blocks, err)
	}
	if blocks, _ := (&Client{AdminURL: admin.URL, Token: "secret"}).Since(context.Background(), 2, before); len(blocks) != 0 {
		t.Fatalf("slot 2 should have no blocks: %+v", blocks)
	}
}

func TestSlotURL(t *testing.T) {
	if u, _ := SlotURL("http://egress-proxy:3128", 2); u != "http://egress-proxy:3130" {
		t.Fatalf("got %q", u)
	}
	if _, err := SlotURL("http://egress-proxy", 0); err == nil || !strings.Contains(err.Error(), "port") {
		t.Fatalf("missing port: %v", err)
	}
}
