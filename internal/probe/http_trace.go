package probe

import (
	"context"
	"crypto/tls"
	"net"
	"net/http/httptrace"
	"sync"
	"time"
)

// httpTraceTimings collects phase timestamps from the dialer and httptrace callbacks.
// Callbacks may fire concurrently from net/http transport goroutines while
// the probe goroutine reads the timestamps after client.Do returns; the
// mutex makes that exchange race-free.
type httpTraceTimings struct {
	mu sync.Mutex

	dnsStart, dnsEnd           time.Time
	connectStart, connectEnd   time.Time
	tlsStart, tlsEnd           time.Time
	wroteRequest, gotFirstByte time.Time
}

// httpTraceTimingsSnapshot is a value-type copy of httpTraceTimings used to
// pass timestamps out of the locked region. Carrying a sync.Mutex by value
// would be a vet error; this type intentionally has none.
type httpTraceTimingsSnapshot struct {
	dnsStart, dnsEnd           time.Time
	connectStart, connectEnd   time.Time
	tlsStart, tlsEnd           time.Time
	wroteRequest, gotFirstByte time.Time
}

func (t *httpTraceTimings) trace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		DNSStart:             func(_ httptrace.DNSStartInfo) { t.set(&t.dnsStart) },
		DNSDone:              func(_ httptrace.DNSDoneInfo) { t.set(&t.dnsEnd) },
		TLSHandshakeStart:    func() { t.set(&t.tlsStart) },
		TLSHandshakeDone:     func(_ tls.ConnectionState, _ error) { t.set(&t.tlsEnd) },
		WroteRequest:         func(_ httptrace.WroteRequestInfo) { t.set(&t.wroteRequest) },
		GotFirstResponseByte: func() { t.set(&t.gotFirstByte) },
	}
}

// The per-probe transport detaches its dial context from the request deadline.
// Restore that deadline so concurrent and sequential attempts share the probe budget.
func (t *httpTraceTimings) tcpDialer(probeCtx context.Context, resolver *net.Resolver) tcpDialFunc {
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		// Keep the request's trace hooks, deadline and cancellation, and also
		// stop the attempt if the transport abandons this dial.
		dialCtx, cancel := context.WithCancel(probeCtx)
		defer cancel()
		stop := context.AfterFunc(ctx, cancel)
		defer stop()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		result, err := dialTCPWithSplitPhases(dialCtx, resolver, addr)
		t.mu.Lock()
		t.dnsStart, t.dnsEnd = result.dnsStart, result.dnsEnd
		t.connectStart, t.connectEnd = result.tcpStart, result.tcpEnd
		t.mu.Unlock()
		return result.conn, err
	}
}

func (t *httpTraceTimings) set(field *time.Time) {
	t.mu.Lock()
	*field = time.Now()
	t.mu.Unlock()
}

func (t *httpTraceTimings) snapshot() httpTraceTimingsSnapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	return httpTraceTimingsSnapshot{
		dnsStart: t.dnsStart, dnsEnd: t.dnsEnd,
		connectStart: t.connectStart, connectEnd: t.connectEnd,
		tlsStart: t.tlsStart, tlsEnd: t.tlsEnd,
		wroteRequest: t.wroteRequest, gotFirstByte: t.gotFirstByte,
	}
}

func buildPhasesFromSnapshot(snap httpTraceTimingsSnapshot, transferEnd time.Time) map[string]time.Duration {
	return buildPhases(
		snap.dnsStart, snap.dnsEnd,
		snap.connectStart, snap.connectEnd,
		snap.tlsStart, snap.tlsEnd,
		snap.wroteRequest, snap.gotFirstByte,
		transferEnd,
	)
}
