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
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

// freeBase finds a base port with n free consecutive ports on 127.0.0.1.
func freeBase(t *testing.T, n int) int {
	t.Helper()
	for try := 0; try < 20; try++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		base := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		ok := true
		for i := 1; i < n && ok; i++ {
			l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", base+i))
			if err != nil {
				ok = false
				continue
			}
			l.Close()
		}
		if ok {
			return base
		}
	}
	t.Fatal("no free consecutive ports")
	return 0
}

func TestListenLocal(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "hello") }))
	defer site.Close()
	p := New(Config{
		Resolver: fakeDNS{"good.test": {publicIP}, "bad.test": {"10.0.0.5"}},
		Dial: func(ctx context.Context, a netip.AddrPort) (net.Conn, error) {
			if a.Addr().String() != publicIP {
				return nil, fmt.Errorf("unexpected address %s", a)
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", site.Listener.Addr().String())
		},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	base := freeBase(t, 2)
	baseURL, stop, err := ListenLocal(p, base, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	slot1, _ := SlotURL(baseURL, 1)

	before := time.Now()
	c := client(slot1)
	resp, err := c.Get("http://good.test/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hello" {
		t.Fatalf("public site through slot 1: %q", body)
	}

	// A private address, the proxy's own port and loopback on an allowed port
	// are all refused.
	for _, u := range []string{"http://bad.test/", fmt.Sprintf("http://127.0.0.1:%d/", base), "http://127.0.0.1/"} {
		resp, err := c.Get(u)
		if err != nil {
			t.Fatalf("%s: %v", u, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: want 403, got %d", u, resp.StatusCode)
		}
	}

	// The proxy reports the blocks to the harness directly, per slot.
	var r Reporter = p
	blocks, _ := r.Since(context.Background(), 1, before)
	if len(blocks) != 3 || blocks[0].RuleID != "hard-private-ip" || blocks[1].RuleID != "hard-port" || blocks[2].RuleID != "hard-private-ip" {
		t.Fatalf("slot 1 blocks: %+v", blocks)
	}
	if b, _ := r.Since(context.Background(), 0, before); len(b) != 0 {
		t.Fatalf("slot 0 must have no blocks: %+v", b)
	}

	// The ports are taken while running and free after stop.
	if _, _, err := ListenLocal(p, base, 1); err == nil {
		t.Fatal("a second listener on the same port must fail")
	}
	stop()
	time.Sleep(50 * time.Millisecond)
	if ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", base)); err != nil {
		t.Fatalf("port not released after stop: %v", err)
	} else {
		ln.Close()
	}
}
