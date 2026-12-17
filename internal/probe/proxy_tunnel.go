// Package probe contains shared HTTP CONNECT tunnel helpers.
package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// proxyConnectResponse captures the proxy's response to a CONNECT request.
// Observed is true when the proxy returned a parseable HTTP response (success
// or failure); StatusCode is only meaningful when Observed is true.
type proxyConnectResponse struct {
	StatusCode int
	Observed   bool
}

// proxyTunnelResult bundles the outputs of dialProxyTunnel. On success conn
// is non-nil and the caller owns it. On error conn is nil; phases and
// connectResp still reflect what was observed up to the failure point.
type proxyTunnelResult struct {
	conn        net.Conn
	phases      map[string]time.Duration
	connectResp proxyConnectResponse
}

// bufferedTunnelConn preserves tunnel bytes read alongside the CONNECT headers.
type bufferedTunnelConn struct {
	net.Conn
	reader *bufio.Reader
	readMu sync.Mutex // net.Conn permits concurrent reads.
}

func (c *bufferedTunnelConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.reader.Read(p)
}

// Tie the raw socket to the probe lifetime, including reads after CONNECT.
type contextProxyConn struct {
	net.Conn
	stop func() bool
}

func proxyConnWithContext(ctx context.Context, conn net.Conn) net.Conn {
	return &contextProxyConn{Conn: conn, stop: context.AfterFunc(ctx, func() { _ = conn.Close() })}
}

func (c *contextProxyConn) Close() error {
	c.stop()
	return c.Conn.Close()
}

// dialProxyTunnel dials proxyURL and issues HTTP CONNECT to tunnelDest.
// On success it returns a byte-stream net.Conn to tunnelDest plus recorded
// phases and the observed CONNECT response. On error it returns phases
// accumulated up to the failure point, the observed CONNECT response (if
// any), closes any connection it opened, and a non-nil error. The caller
// owns the returned connection on success and must close it.
//
// proxyTLSSkipVerify controls whether the proxy TLS hop (only for https://
// proxy endpoints) skips certificate verification. It comes from the selected
// proxy registry entry, not from target probe_opts.tls_skip_verify.
//
// resolver overrides the DNS path used to resolve the proxy hostname.
// Callers pass net.DefaultResolver (or BuildResolver("")) for the system
// path, or BuildResolver("ip:port") to pin lookups to a specific server.
func dialProxyTunnel(ctx context.Context, proxyURL *url.URL, tunnelDest string, proxyTLSSkipVerify bool, proxyAuthHeader string, resolver *net.Resolver) (proxyTunnelResult, error) {
	proxyAddr := hostPortForURL(proxyURL)
	start := time.Now()
	phases := make(map[string]time.Duration, 3)
	result := proxyTunnelResult{phases: phases}

	dial, err := dialTCPWithSplitPhases(ctx, resolver, proxyAddr)
	proxyDialDone := time.Now()
	addObservedPhase(phases, PhaseProxyDial, proxyDialDone, start)
	if err != nil {
		return result, fmt.Errorf("proxy dial: %s", err.Error())
	}
	proxyConn := proxyConnWithContext(ctx, dial.conn)

	closeOnError := true
	defer func() {
		if closeOnError {
			_ = proxyConn.Close()
		}
	}()

	if proxyURL.Scheme == "https" {
		host, _, _ := net.SplitHostPort(proxyAddr)
		tlsCfg := &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: proxyTLSSkipVerify,
		}
		tlsConn := tls.Client(proxyConn, tlsCfg)
		tlsStart := time.Now()
		err := tlsConn.HandshakeContext(ctx)
		tlsEnd := time.Now()
		addObservedPhase(phases, PhaseProxyTLS, tlsEnd, tlsStart)
		if err != nil {
			return result, fmt.Errorf("proxy tls handshake: %s", err.Error())
		}
		proxyConn = tlsConn
	}

	// Set a deadline on the proxy connection so the CONNECT write/read
	// cannot hang past the probe timeout. tls.Conn.SetDeadline propagates
	// to the underlying net.Conn, so this covers both operations.
	if deadline, ok := ctx.Deadline(); ok {
		if err := proxyConn.SetDeadline(deadline); err != nil {
			return result, fmt.Errorf("set deadline: %s", err.Error())
		}
	}

	// For CONNECT the request-target must be "host:port" (RFC 7231
	// section 4.3.6). Build the URL explicitly so req.Write emits the
	// correct form instead of treating a bare "host:port" as scheme:opaque.
	connectReq := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: tunnelDest},
		Host:   tunnelDest,
		Header: make(http.Header),
	}
	connectReq = connectReq.WithContext(ctx)
	setProxyAuthorization(connectReq, proxyAuthHeader)

	connectStart := time.Now()
	if err := connectReq.Write(proxyConn); err != nil {
		addObservedPhase(phases, PhaseProxyConnect, time.Now(), connectStart)
		return result, fmt.Errorf("writing CONNECT request: %s", err.Error())
	}

	reader := bufio.NewReader(proxyConn)
	resp, err := readFinalProxyResponse(reader, connectReq)
	addObservedPhase(phases, PhaseProxyConnect, time.Now(), connectStart)
	if err != nil {
		return result, fmt.Errorf("reading CONNECT response: %s", err.Error())
	}
	result.connectResp = proxyConnectResponse{StatusCode: resp.StatusCode, Observed: true}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_ = dial.conn.Close() // Discard any error body without draining the stream.
		_ = resp.Body.Close()
		return result, fmt.Errorf("proxy CONNECT returned status %d", resp.StatusCode)
	}

	// After a successful CONNECT every byte following the headers belongs to
	// the tunnel. Closing an HTTP body here could drain part of that stream.
	closeOnError = false
	result.conn = proxyConn
	if reader.Buffered() > 0 {
		result.conn = &bufferedTunnelConn{Conn: proxyConn, reader: reader}
	}
	return result, nil
}

// hostPortForURL returns host:port from a proxy URL, applying the scheme
// default (443 for https, 80 otherwise) when the URL has no explicit port.
func hostPortForURL(u *url.URL) string {
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// setProxyAuthorization applies a pre-resolved Proxy-Authorization header.
func setProxyAuthorization(req *http.Request, proxyAuthHeader string) {
	if proxyAuthHeader == "" {
		return
	}
	req.Header.Set("Proxy-Authorization", proxyAuthHeader)
}
