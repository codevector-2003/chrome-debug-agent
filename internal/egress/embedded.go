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
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"
)

// Reporter tells the harness which requests were refused for a session slot.
// A *Client reads them from a separate proxy's admin API; a *Proxy running
// in the agent's own process answers directly.
type Reporter interface {
	Since(ctx context.Context, slot int, t time.Time) ([]Block, error)
}

// Since returns the slot's blocks after t. It lets an embedded proxy serve as
// the harness's Reporter without an admin API.
func (p *Proxy) Since(_ context.Context, slot int, t time.Time) ([]Block, error) {
	return p.Blocks(slot, t), nil
}

// ListenLocal runs the proxy inside the calling process: one listener per
// session slot on 127.0.0.1, at basePort+slot. It returns the base URL to give
// SlotURL and a function that stops the listeners.
//
// This is the embedded egress mode, for platforms where a separate proxy
// deployment and a NetworkPolicy cannot be added. Every request Chrome makes
// still goes through the proxy and is checked. Requests to the proxy's own
// address, or to anything else on loopback, are refused like any private
// address, so a page cannot reach the agent's ports through it.
func ListenLocal(p *Proxy, basePort, slots int) (baseURL string, stop func(), err error) {
	if slots <= 0 {
		return "", nil, errors.New("egress: at least one slot is required")
	}
	if basePort <= 0 || basePort+slots-1 > 65535 {
		return "", nil, fmt.Errorf("egress: invalid base port %d", basePort)
	}
	var servers []*http.Server
	stop = func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, s := range servers {
			_ = s.Shutdown(ctx)
		}
	}
	for slot := 0; slot < slots; slot++ {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", basePort+slot))
		if err != nil {
			stop()
			return "", nil, fmt.Errorf("egress: listen for slot %d: %w", slot, err)
		}
		srv := &http.Server{Handler: p.Handler(slot), ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, srv)
		go func() { _ = srv.Serve(ln) }()
	}
	return fmt.Sprintf("http://127.0.0.1:%d", basePort), stop, nil
}
