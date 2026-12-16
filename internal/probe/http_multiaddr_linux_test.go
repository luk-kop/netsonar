package probe

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"netsonar/internal/config"
)

// occupyAcceptQueue leaves one established connection in a zero-backlog
// Linux listener. Subsequent TCP handshakes must wait, even on loopback.
func occupyAcceptQueue(t *testing.T, addr string) {
	t.Helper()
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	raw, err := ln.(*net.TCPListener).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var listenErr error
	if err := raw.Control(func(fd uintptr) { listenErr = unix.Listen(int(fd), 0) }); err != nil {
		t.Fatal(err)
	}
	if listenErr != nil {
		t.Fatal(listenErr)
	}
	var d net.Dialer
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
}

func TestHTTPMultiAddress_SilentFirstAddress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "ready")
	}))
	defer srv.Close()
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	occupyAcceptQueue(t, net.JoinHostPort("127.0.0.2", port))
	dns := startTestDNSServer(t, map[string][]testDNSAnswer{
		"multi.test": {{testDNSTypeA, "127.0.0.2"}, {testDNSTypeA, "127.0.0.1"}},
	})
	endpoint := "http://multi.test:" + port
	proxy := testResolvedProxy(endpoint)
	for _, tc := range []struct {
		name    string
		prober  Prober
		address string
		phase   string
	}{
		{"http", NewHTTPProber(false, true, nil), endpoint, PhaseTCPConnect},
		{"http_body", NewHTTPBodyProber(false, true, nil, ""), endpoint, PhaseTCPConnect},
		{"forward_proxy", NewHTTPProber(false, true, proxy), "http://origin.invalid", PhaseProxyDial},
		{"connect_proxy", &ProxyProber{}, "origin.invalid:443", PhaseProxyDial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			target := config.TargetConfig{Address: tc.address, DNSResolver: &dns, ProbeOpts: config.ProbeOptions{BodyMatchString: "ready"}}
			if tc.name == "connect_proxy" {
				target.ResolvedProxy = proxy
			}
			result := tc.prober.Probe(ctx, target)
			if !result.Success || result.Phases[tc.phase] < 300*time.Millisecond {
				t.Fatalf("expected fallback after a stalled dial; phases=%v error=%q", result.Phases, result.Error)
			}
		})
	}
}
