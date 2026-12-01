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

// Package executor connects to chrome-devtools-mcp and calls its tools. It
// is the only code that reaches the browser.
//
// Two transports:
//   - local: chrome-devtools-mcp runs as a child process over stdio, one per
//     session, so one Chrome per session inside the agent's container.
//   - proxy: an Agent Manager MCP proxy over streamable HTTP. The proxy
//     forwards to the mcp-bridge service, which starts one Chrome per MCP
//     session. Tools switched off in the Agent Manager console are refused at
//     the gateway.
package executor

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Options configure how chrome-devtools-mcp and Chrome are started.
type Options struct {
	Command        []string // e.g. ["chrome-devtools-mcp"] or ["npx","-y","chrome-devtools-mcp@1.13.0"]
	ChromePath     string   // passed as --executablePath when set
	ProxyServer    string   // egress proxy, passed as --proxyServer when set
	ChromeArgs     []string // extra Chrome flags, e.g. --no-sandbox in containers
	FilesystemRoot string   // the only directory tools may write to
	ToolTimeout    time.Duration

	// Proxy transport. When ProxyURL is set, Command and the Chrome options
	// are not used: the bridge behind the proxy owns the browser.
	ProxyURL    string // e.g. CHROME_MCP_URL injected by Agent Manager
	ProxyAPIKey string // sent as X-API-Key, the MCP proxy default
}

// Fixed flags. They are not configurable because they are security or
// privacy controls:
//   - --no-usage-statistics / --no-performance-crux: by default the server
//     sends usage data and trace URLs to Google.
//   - JavaScript evaluation stays on so the harness can inspect click targets
//     (covered, hidden, text vs name). The model can never run JavaScript:
//     evaluate_script and set_logpoints are not in its tool set and are denied
//     as unknown tools, and the harness runs one fixed script.
//   - --no-file-navigations: refuses file: URLs, below the harness's check.
//   - --redactNetworkHeaders: strips sensitive headers from network output.
//   - --isolated: a temporary profile, deleted when the browser closes.
func (o Options) args() []string { return append(append([]string{}, o.Command[1:]...), o.Flags()...) }

// Flags returns the chrome-devtools-mcp flags, without the command. The
// mcp-bridge uses the same flags.
func (o Options) Flags() []string {
	var a []string
	a = append(a,
		"--headless",
		"--isolated",
		"--no-usage-statistics",
		"--no-performance-crux",
		"--no-file-navigations",
		"--redactNetworkHeaders",
		"--viewport=1280x800",
		"--screenshotMaxWidth=1280",
		"--chromeArg=--disable-quic",
		// No traffic of Chrome's own (updates, sync, pings, safe browsing
		// lookups): only the page's requests leave the browser.
		"--chromeArg=--disable-background-networking",
		"--chromeArg=--disable-component-update",
		"--chromeArg=--disable-sync",
		"--chromeArg=--disable-domain-reliability",
		"--chromeArg=--disable-client-side-phishing-detection",
		"--chromeArg=--no-pings",
		"--chromeArg=--disable-features=NetworkTimeServiceQuerying,OptimizationHints,Translate,MediaRouter,AutofillServerCommunication,CertificateTransparencyComponentUpdater",
		// Chrome's own Google service calls (account checks, component
		// updates) ignore the flags above. Pointing them at 0.0.0.0 sends
		// them to the egress proxy, which refuses them; the harness leaves
		// them out of what it reports to the model. Verified quiet with
		// Debian Chromium; branded Google Chrome still makes a few calls.
		"--chromeArg=--gaia-url=http://0.0.0.0",
		"--chromeArg=--google-apis-url=http://0.0.0.0",
		"--chromeArg=--lso-url=http://0.0.0.0",
		"--chromeArg=--google-base-url=http://0.0.0.0",
		"--chromeArg=--variations-server-url=http://0.0.0.0",
		"--chromeArg=--component-updater=url-source=http://0.0.0.0",
		"--chromeArg=--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
	)
	if o.ChromePath != "" {
		a = append(a, "--executablePath="+o.ChromePath)
	}
	if o.ProxyServer != "" {
		// Chrome bypasses any proxy for loopback and link-local addresses,
		// which include the cloud metadata address 169.254.169.254.
		// "<-loopback>" removes that built-in bypass, so those requests go to
		// the egress proxy too, and are refused there.
		a = append(a, "--proxyServer="+o.ProxyServer, "--chromeArg=--proxy-bypass-list=<-loopback>")
	}
	if o.FilesystemRoot != "" {
		a = append(a, "--filesystemRoot="+o.FilesystemRoot)
	}
	for _, c := range o.ChromeArgs {
		a = append(a, "--chromeArg="+c)
	}
	return a
}

// Browser is one chrome-devtools-mcp process and its Chrome.
type Browser struct {
	cs      *mcp.ClientSession
	timeout time.Duration
}

// Start connects to the browser: through the MCP proxy when ProxyURL is
// set, otherwise by launching chrome-devtools-mcp over stdio.
func Start(ctx context.Context, o Options) (*Browser, error) {
	var transport mcp.Transport
	what := "start chrome-devtools-mcp"
	if o.ProxyURL != "" {
		what = "connect to the MCP proxy"
		transport = &mcp.StreamableClientTransport{
			Endpoint:   o.ProxyURL,
			HTTPClient: &http.Client{Transport: headerTransport{key: o.ProxyAPIKey, next: http.DefaultTransport}},
		}
	} else {
		if len(o.Command) == 0 {
			return nil, fmt.Errorf("no MCP command configured")
		}
		cmd := exec.Command(o.Command[0], o.args()...)
		cmd.Stderr = os.Stderr
		transport = &mcp.CommandTransport{Command: cmd, TerminateDuration: 3 * time.Second}
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "chrome-debug-agent", Version: "0.1.0"}, nil)
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cs, err := client.Connect(cctx, transport, nil)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	t := o.ToolTimeout
	if t <= 0 {
		t = 30 * time.Second
	}
	return &Browser{cs: cs, timeout: t}, nil
}

// headerTransport adds the MCP proxy API key to every request.
type headerTransport struct {
	key  string
	next http.RoundTripper
}

func (t headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if t.key != "" {
		r = r.Clone(r.Context())
		r.Header.Set("X-API-Key", t.key)
	}
	return t.next.RoundTrip(r)
}

// Image is an image returned by a tool, such as a screenshot.
type Image struct {
	MIMEType string
	Data     []byte
}

// Result is the output of a tool call. Images are kept apart from Text so
// they never reach the model.
type Result struct {
	Text    string
	IsError bool
	Images  []Image
}

// Tools lists the tools the server offers. Behind an Agent Manager MCP
// proxy, this reflects the tools switched on in the console if the gateway
// filters the list; calls to switched-off tools are refused either way.
func (b *Browser) Tools(ctx context.Context) ([]string, error) {
	var names []string
	cursor := ""
	for {
		cctx, cancel := context.WithTimeout(ctx, b.timeout)
		res, err := b.cs.ListTools(cctx, &mcp.ListToolsParams{Cursor: cursor})
		cancel()
		if err != nil {
			return nil, fmt.Errorf("list tools: %w", err)
		}
		for _, t := range res.Tools {
			names = append(names, t.Name)
		}
		if res.NextCursor == "" {
			break
		}
		cursor = res.NextCursor
	}
	sort.Strings(names)
	return names, nil
}

// Call runs one tool with a timeout.
func (b *Browser) Call(ctx context.Context, tool string, args map[string]any) (Result, error) {
	if args == nil {
		args = map[string]any{}
	}
	cctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	r, err := b.cs.CallTool(cctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		return Result{}, fmt.Errorf("%s: %w", tool, err)
	}
	var sb strings.Builder
	out := Result{IsError: r.IsError}
	for _, c := range r.Content {
		switch v := c.(type) {
		case *mcp.TextContent:
			sb.WriteString(v.Text)
		case *mcp.ImageContent:
			out.Images = append(out.Images, Image{MIMEType: v.MIMEType, Data: v.Data})
			sb.WriteString("[image]")
		default:
			sb.WriteString("[non-text content omitted]")
		}
	}
	out.Text = sb.String()
	return out, nil
}

// Close stops chrome-devtools-mcp, which closes Chrome and deletes its
// temporary profile.
func (b *Browser) Close() error { return b.cs.Close() }
