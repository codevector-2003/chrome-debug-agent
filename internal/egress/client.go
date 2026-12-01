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
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Client asks the proxy's admin API which requests it blocked for a slot.
type Client struct {
	AdminURL string // e.g. http://egress-proxy:3199
	Token    string
	HTTP     *http.Client
}

// Since returns the slot's blocks after t.
func (c *Client) Since(ctx context.Context, slot int, t time.Time) ([]Block, error) {
	q := url.Values{"slot": {strconv.Itoa(slot)}, "since": {t.UTC().Format(time.RFC3339Nano)}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.AdminURL, "/")+"/v1/blocks?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("egress admin returned HTTP %d", resp.StatusCode)
	}
	var out struct {
		Blocks []Block `json:"blocks"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out.Blocks, nil
}

// SlotURL returns the proxy address for a session slot: slot N uses the base
// port plus N.
func SlotURL(base string, slot int) (string, error) {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("EGRESS_PROXY_URL must look like http://egress-proxy:3128, got %q", base)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return "", fmt.Errorf("EGRESS_PROXY_URL needs a port, got %q", base)
	}
	u.Host = u.Hostname() + ":" + strconv.Itoa(port+slot)
	return u.String(), nil
}
