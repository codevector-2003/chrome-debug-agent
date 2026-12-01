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

package policy

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Resolver looks up the addresses of a host. *net.Resolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// URLVerdict is the result of checking a URL the agent wants to open.
type URLVerdict struct {
	OK     bool
	Host   string
	RuleID string
	Reason string
}

func urlDeny(rule, reason string) URLVerdict { return URLVerdict{RuleID: rule, Reason: reason} }

var extraBlocked = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // documentation
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved, includes broadcast
	netip.MustParsePrefix("64:ff9b:1::/48"),  // local-use NAT64
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
}

// nat64 is the NAT64 well-known prefix. DNS64 resolvers, common on
// IPv6-first networks, answer for IPv4-only hosts with synthesized addresses
// in it, such as 64:ff9b::df8:a240 for 13.248.162.64.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// embedded4 returns the IPv4 address inside a NAT64 address.
func embedded4(ip netip.Addr) netip.Addr {
	b := ip.As16()
	return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
}

// BlockedIP reports whether the agent must never connect to ip: loopback,
// private, link-local (which includes cloud metadata 169.254.169.254),
// multicast, unspecified and other non-public ranges. A NAT64 address is
// judged by the IPv4 address it embeds, so 64:ff9b::a9fe:a9fe (the metadata
// address) stays blocked while a public host's DNS64 answer is allowed.
func BlockedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if nat64.Contains(ip) {
		return BlockedIP(embedded4(ip))
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || !ip.IsValid() {
		return true
	}
	for _, p := range extraBlocked {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// numericLabel matches a label browsers may read as part of an IPv4 address
// written in decimal, octal or hex (http://2130706433/, http://0x7f.1/).
var numericLabel = regexp.MustCompile(`^(0x[0-9a-f]*|[0-9]+)$`)

func nonCanonicalIPv4(host string) bool {
	labels := strings.Split(host, ".")
	for _, l := range labels {
		if !numericLabel.MatchString(l) {
			return false
		}
	}
	// Every label is numeric. Only a plain dotted quad is acceptable, and
	// that is handled as an IP literal before this check.
	return true
}

// MatchesDomain reports whether host is covered by the allowlist. "*" allows
// any host; "example.com" allows example.com and its subdomains.
func MatchesDomain(host string, allowed []string) bool {
	for _, d := range allowed {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "*" {
			return true
		}
		d = strings.TrimPrefix(d, "*.")
		if d != "" && (host == d || strings.HasSuffix(host, "."+d)) {
			return true
		}
	}
	return false
}

// CheckURL decides whether the agent may open raw. It enforces the scheme,
// the allowlist, and that the host resolves only to public addresses.
//
// This check runs in the harness before Chrome is asked to navigate. The
// egress proxy repeats it on every connection Chrome makes, which also covers
// redirects and DNS answers that change between the two lookups.
func CheckURL(ctx context.Context, r Resolver, allowed []string, raw string) URLVerdict {
	if raw == "about:blank" {
		return URLVerdict{OK: true, Host: ""}
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return urlDeny("hard-url-invalid", "the URL could not be parsed")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return urlDeny("hard-scheme", "only http and https URLs may be opened")
	}
	if u.User != nil {
		return urlDeny("hard-userinfo", "URLs with user:password@ are not allowed")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if rule, reason := staticHost(host); rule != "" {
		return urlDeny(rule, reason)
	}
	if paymentHost(host) {
		return urlDeny("hard-payment-domain", "payment and checkout sites are never opened")
	}
	if !MatchesDomain(host, allowed) {
		return urlDeny("deny-domain-not-allowed", "the host is not in ALLOWED_DOMAINS")
	}
	if _, rule, reason := resolvePublic(ctx, r, host); rule != "" {
		return urlDeny(rule, reason)
	}
	return URLVerdict{OK: true, Host: host}
}

// HostVerdict is the result of checking a host the browser connects to.
type HostVerdict struct {
	OK     bool
	Addrs  []netip.Addr // the public addresses to connect to
	RuleID string
	Reason string
}

// CheckHost decides whether a connection to host may be made, and returns
// the addresses to dial. It applies the hard network rules only: no local or
// internal names, no numeric-IP tricks, and only public addresses. The egress
// proxy uses it for every connection Chrome makes, including sub-resources
// and redirects; the navigation allowlist stays in the harness.
func CheckHost(ctx context.Context, r Resolver, host string) HostVerdict {
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if rule, reason := staticHost(host); rule != "" {
		return HostVerdict{RuleID: rule, Reason: reason}
	}
	addrs, rule, reason := resolvePublic(ctx, r, host)
	if rule != "" {
		return HostVerdict{RuleID: rule, Reason: reason}
	}
	return HostVerdict{OK: true, Addrs: addrs}
}

// staticHost checks what can be decided from the name alone.
func staticHost(host string) (rule, reason string) {
	if host == "" {
		return "hard-url-invalid", "the URL has no host"
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".internal") ||
		strings.HasSuffix(host, ".local") {
		return "hard-private-host", "local and internal host names are never allowed"
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if BlockedIP(ip) {
			return "hard-private-ip", "private, loopback, link-local and metadata addresses are never allowed"
		}
	} else if nonCanonicalIPv4(host) {
		return "hard-numeric-host", "IP addresses written in decimal, octal or hex are not allowed"
	}
	return "", ""
}

// resolvePublic resolves host and fails if any answer is not public: a name
// that resolves to both a public and a private address is refused.
func resolvePublic(ctx context.Context, r Resolver, host string) ([]netip.Addr, string, string) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, "", ""
	}
	lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := r.LookupNetIP(lctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return nil, "hard-dns-failed", "the host name could not be resolved"
	}
	for i, a := range addrs {
		if BlockedIP(a) {
			return nil, "hard-private-ip", "the host resolves to a private or reserved address"
		}
		addrs[i] = a.Unmap()
	}
	// Dial real addresses first: a synthesized NAT64 address works only
	// where the network routes it.
	sort.SliceStable(addrs, func(i, j int) bool { return !nat64.Contains(addrs[i]) && nat64.Contains(addrs[j]) })
	return addrs, "", ""
}

// DefaultResolver is the system resolver.
var DefaultResolver Resolver = net.DefaultResolver

// paymentDomains are never opened, in any mode.
var paymentDomains = []string{
	"checkout.stripe.com", "billing.stripe.com", "paypal.com", "pay.google.com",
	"payments.google.com", "pay.amazon.com", "checkout.shopify.com", "squareup.com",
	"adyen.com", "braintreegateway.com", "klarna.com", "afterpay.com",
}

func paymentHost(host string) bool { return MatchesDomain(host, paymentDomains) }
