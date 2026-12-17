package probe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"

	"netsonar/internal/resolvconf"
)

var (
	errDNSOnion     = errors.New("DNS lookup blocked for .onion name")
	errDNSNoData    = errors.New("NODATA")
	errDNSNameError = errors.New("NXDOMAIN")
)

// Tests override this path.
var systemResolvConf = "/etc/resolv.conf"

// Used with an explicit dns_server; they match the resolv.conf defaults.
const (
	defaultDNSAttempts       = 2
	defaultDNSTimeoutSeconds = 5
)

// Check the final DNS label, including names with presentation-format escapes.
func isOnionName(name string) bool {
	if !strings.Contains(name, `\`) {
		name = strings.TrimSuffix(strings.ToLower(name), ".")
		return name == "onion" || strings.HasSuffix(name, ".onion")
	}
	var wire [255]byte
	n, err := dns.PackDomainName(dns.Fqdn(name), wire[:], 0, nil, false)
	if err != nil {
		return false
	}
	for i := 0; i < n-1; {
		size := int(wire[i])
		i++
		if i+size == n-1 {
			return strings.EqualFold(string(wire[i:i+size]), "onion")
		}
		i += size
	}
	return false
}

func resolveDNSRecords(ctx context.Context, server, name, queryType string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if isOnionName(name) {
		return nil, errDNSOnion
	}
	qtype := dns.StringToType[queryType]
	switch qtype {
	case dns.TypeA, dns.TypeAAAA:
		if server == "" {
			// Preserve system address lookup (including /etc/hosts). On a
			// negative result Go combines NXDOMAIN and NODATA into IsNotFound.
			network := "ip4"
			if qtype == dns.TypeAAAA {
				network = "ip6"
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, network, name)
			if err == nil && len(ips) > 0 {
				records := make([]string, len(ips))
				for i, ip := range ips {
					if qtype == dns.TypeA {
						ip = ip.Unmap()
					}
					records[i] = ip.String()
				}
				return records, nil
			}
			var de *net.DNSError
			if err != nil && (!errors.As(err, &de) || !de.IsNotFound) {
				return nil, err
			}
		}
	case dns.TypeCNAME:
		// LookupCNAME can synthesize a name from A/AAAA or hosts entries.
	default:
		return nil, fmt.Errorf("unsupported dns_query_type: %s", queryType)
	}

	if server != "" {
		// An explicit server must not inherit host settings: search domains
		// could turn a missing name into a success for a different one.
		if _, _, err := net.SplitHostPort(server); err != nil {
			server = net.JoinHostPort(server, "53")
		}
		cfg := &dns.ClientConfig{Attempts: defaultDNSAttempts, Timeout: defaultDNSTimeoutSeconds}
		return lookupDNSCandidate(ctx, dns.Fqdn(name), qtype, cfg, []string{server}, "udp")
	}

	data, err := os.ReadFile(systemResolvConf)
	if err != nil {
		return nil, fmt.Errorf("read system DNS configuration: %w", err)
	}
	cfg, err := dns.ClientConfigFromReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("parse system DNS configuration: %w", err)
	}
	network := dnsTransport(string(data))
	var servers []string
	hosts, _ := resolvconf.Nameservers(string(data))
	for _, host := range hosts {
		servers = append(servers, net.JoinHostPort(host, cfg.Port))
	}
	if len(servers) == 0 {
		return nil, errors.New("no valid DNS nameservers configured")
	}

	return lookupDNSSearch(ctx, name, qtype, cfg, servers, network)
}

// lookupDNSSearch tries each search candidate in order. Only a definitive
// negative answer moves on to the next one: after a timeout or SERVFAIL, a
// wildcard under a search domain could report success for a different name.
func lookupDNSSearch(ctx context.Context, name string, qtype uint16, cfg *dns.ClientConfig, servers []string, network string) ([]string, error) {
	var preferredErr error
	exactTried := false
	for _, candidate := range cfg.NameList(name) {
		if isOnionName(candidate) {
			preferredErr = errDNSOnion
			continue
		}
		records, err := lookupDNSCandidate(ctx, candidate, qtype, cfg, servers, network)
		if err == nil || errors.Is(err, errDNSOnion) {
			return records, err
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		exact := strings.EqualFold(candidate, dns.Fqdn(name))
		exactTried = exactTried || exact
		if preferredErr == nil || exact {
			preferredErr = err
		}
		if !errors.Is(err, errDNSNameError) && !errors.Is(err, errDNSNoData) {
			if exactTried {
				return nil, preferredErr // Prefer the error for the configured name.
			}
			return nil, err
		}
	}
	return nil, preferredErr
}

// The DNS library reads search domains, attempts and timeouts, but omits use-vc.
func dnsTransport(config string) string {
	for line := range strings.SplitSeq(config, "\n") {
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "options" {
			continue
		}
		for _, option := range fields[1:] {
			switch option {
			case "use-vc", "usevc", "tcp":
				return "tcp"
			}
		}
	}
	return "udp"
}

func lookupDNSCandidate(ctx context.Context, name string, qtype uint16, cfg *dns.ClientConfig, servers []string, network string) ([]string, error) {
	visited := make(map[string]bool)
	for {
		answer, err := queryDNSAnswer(ctx, name, qtype, cfg, servers, network)
		if err != nil {
			return nil, err
		}
		records, next, err := dnsAnswerRecords(answer, name, qtype, visited)
		if err != nil || len(records) > 0 {
			return records, err
		}
		if next == "" {
			return nil, fmt.Errorf("%s: %w (no %s record)", name, errDNSNoData, dns.TypeToString[qtype])
		}
		name = next
	}
}

func queryDNSAnswer(ctx context.Context, name string, qtype uint16, cfg *dns.ClientConfig, servers []string, network string) ([]dns.RR, error) {
	req := new(dns.Msg)
	req.SetQuestion(name, qtype)
	var lastErr error
	referrals := make(map[string]error)
	for range cfg.Attempts {
		for _, server := range servers {
			if referrals[server] != nil {
				continue
			}
			resp, err := exchangeDNS(ctx, server, network, req, time.Duration(cfg.Timeout)*time.Second)
			if network == "udp" && err == nil && resp.Truncated {
				resp, err = exchangeDNS(ctx, server, "tcp", req, time.Duration(cfg.Timeout)*time.Second)
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if err != nil {
				lastErr = fmt.Errorf("query %s at %s: %w", name, server, err)
				continue
			}
			if resp.Truncated {
				lastErr = fmt.Errorf("truncated TCP response from %s", server)
				continue
			}
			switch resp.Rcode {
			case dns.RcodeNameError:
				return nil, fmt.Errorf("%s at %s: %w", name, server, errDNSNameError)
			case dns.RcodeSuccess:
				if zone := delegatedZone(resp, name); zone != "" {
					referrals[server] = fmt.Errorf("%s at %s: DNS referral for %s", name, server, zone)
					continue
				}
				return resp.Answer, nil
			default:
				lastErr = fmt.Errorf("%s at %s: DNS response %s", name, server, dns.RcodeToString[resp.Rcode])
			}
		}
		if len(referrals) == len(servers) {
			break
		}
	}
	for _, server := range servers {
		if referral := referrals[server]; referral != nil {
			return nil, errors.Join(referral, lastErr)
		}
	}
	return nil, lastErr
}

// An NS record for an enclosing zone can delegate an unanswered query.
// A covering SOA identifies a negative answer even when NS records accompany it.
func delegatedZone(resp *dns.Msg, name string) string {
	if len(resp.Answer) != 0 {
		return ""
	}
	var zone string
	for _, rr := range resp.Ns {
		h := rr.Header()
		if h.Class != dns.ClassINET || !dns.IsSubDomain(h.Name, name) {
			continue
		}
		switch h.Rrtype {
		case dns.TypeSOA:
			return ""
		case dns.TypeNS:
			zone = h.Name
		}
	}
	return zone
}

func exchangeDNS(ctx context.Context, server, network string, req *dns.Msg, timeout time.Duration) (*dns.Msg, error) {
	client := dns.Client{Net: network, Timeout: timeout}
	conn, err := client.DialContext(ctx, server)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	resp, _, err := client.ExchangeWithConnContext(ctx, req, conn)
	if err != nil {
		return nil, err
	}
	if !resp.Response || resp.Opcode != req.Opcode || len(resp.Question) != 1 ||
		!strings.EqualFold(resp.Question[0].Name, req.Question[0].Name) ||
		resp.Question[0].Qclass != dns.ClassINET || resp.Question[0].Qtype != req.Question[0].Qtype {
		return nil, errors.New("unexpected DNS response question")
	}
	return resp, nil
}

// For address lookups accept records belonging to the queried name or its
// alias chain in the answer. A CNAME lookup returns the queried owner's alias.
func dnsAnswerRecords(answer []dns.RR, name string, qtype uint16, visited map[string]bool) ([]string, string, error) {
	aliases := make(map[string]string)
	values := make(map[string][]string)
	for _, rr := range answer {
		h := rr.Header()
		if h.Class != dns.ClassINET {
			continue
		}
		owner := strings.ToLower(h.Name)
		if alias, ok := rr.(*dns.CNAME); ok {
			aliases[owner] = strings.ToLower(alias.Target)
		}
		if h.Rrtype != qtype {
			continue
		}
		switch r := rr.(type) {
		case *dns.A:
			values[owner] = append(values[owner], r.A.String())
		case *dns.AAAA:
			values[owner] = append(values[owner], netip.AddrFrom16([16]byte(r.AAAA)).String())
		case *dns.CNAME:
			values[owner] = append(values[owner], strings.TrimSuffix(r.Target, "."))
		}
	}
	start := strings.ToLower(name)
	for owner := start; ; {
		if records := values[owner]; len(records) > 0 {
			return records, "", nil
		}
		next := aliases[owner]
		if next == "" {
			if owner == start {
				return nil, "", nil
			}
			return nil, owner, nil // Query the unresolved target under the same deadline.
		}
		if isOnionName(next) {
			return nil, "", errDNSOnion
		}
		visited[owner] = true
		if visited[next] {
			return nil, "", fmt.Errorf("CNAME loop at %s", next)
		}
		const maxAliasHops = 16
		if len(visited) > maxAliasHops {
			return nil, "", fmt.Errorf("CNAME chain exceeds %d hops", maxAliasHops)
		}
		owner = next
	}
}
