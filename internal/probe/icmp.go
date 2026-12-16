// Package probe — ICMPProber implementation.
package probe

import (
	"context"
	"fmt"
	"math"
	"net"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"

	"netsonar/internal/config"
)

// ICMPProber probes ICMP reachability by sending echo requests and measuring
// round-trip time and packet loss.
type ICMPProber struct{}

// Probe executes an ICMP ping sequence against target.Address.
//
// Preconditions:
//   - target.Address is a valid hostname or IP address (no port)
//   - The kernel allows unprivileged ICMP (net.ipv4.ping_group_range includes process effective or supplementary GID)
//   - target.ProbeOpts.PingCount >= 1 (defaults to 1 if zero)
//
// Postconditions:
//   - result.Duration is the wall-clock duration of the full probe
//   - result.ICMPAvgRTT is the average RTT across all successful pings
//   - result.ICMPStddevRTT is the population stddev RTT across successful pings
//   - result.PacketLoss = (sent - received) / sent, range [0.0, 1.0]
//   - result.Success is true if at least one echo reply was received
//   - The ICMP socket is always closed before returning
//   - result.Error is non-empty when Success is false
func (p *ICMPProber) Probe(ctx context.Context, target config.TargetConfig) (result ProbeResult) {
	start := time.Now()
	defer func() { result.Duration = time.Since(start) }()

	pingCount := target.ProbeOpts.PingCount
	if pingCount <= 0 {
		pingCount = 1
	}

	pingInterval := time.Duration(target.ProbeOpts.PingIntervalSec * float64(time.Second))
	if pingInterval <= 0 {
		pingInterval = time.Second
	}

	// Resolve the target address to an IPv4 address. Emits PhaseDNSResolve
	// only when the input was a hostname and a lookup was performed.
	resolved, err := resolveIPv4(ctx, resolverFor(target.DNSResolver), target.Address)
	if resolved.dnsStart != (time.Time{}) {
		phases := make(map[string]time.Duration, 1)
		addObservedPhase(phases, PhaseDNSResolve, resolved.dnsEnd, resolved.dnsStart)
		if len(phases) > 0 {
			result.Phases = phases
		}
	}
	if err != nil {
		result.Error = fmt.Sprintf("resolve IPv4 address: %s", err)
		result.PacketLoss = 1.0
		return result
	}
	dst := resolved.addr

	// Open an unprivileged ICMP connection (SOCK_DGRAM). This does not
	// require CAP_NET_RAW — the kernel handles ICMP ID assignment and
	// filters responses per socket. Requires net.ipv4.ping_group_range
	// to include the process effective or supplementary GID (default on most Linux distributions).
	conn, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		result.Error = fmt.Sprintf("listen icmp: %s (check net.ipv4.ping_group_range)", err)
		result.PacketLoss = 1.0
		return result
	}

	phases := result.Phases
	result = probeICMPConn(ctx, conn, dst, pingCount, pingInterval)
	if phases != nil {
		result.Phases = phases
	}

	return result
}

// probeICMPConn owns conn for the entire sequence.
func probeICMPConn(ctx context.Context, conn net.PacketConn, dst *net.IPAddr, count int, interval time.Duration) ProbeResult {
	defer func() { _ = conn.Close() }()
	// Closing the probe-owned socket also interrupts an in-flight read on reload or stop.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	return runICMPEchoSequence(ctx, count, interval, func(ctx context.Context, seq int) (time.Duration, bool, error) {
		// The kernel assigns the ICMP ID on the unprivileged ping socket.
		return sendEcho(ctx, conn, dst, 0, seq)
	})
}

func runICMPEchoSequence(
	ctx context.Context,
	pingCount int,
	pingInterval time.Duration,
	sendEcho func(context.Context, int) (time.Duration, bool, error),
) (result ProbeResult) {
	var (
		totalRTT        time.Duration
		totalRTTSquared float64
		received        int
		actualSent      int
	)

	for seq := 0; seq < pingCount; seq++ {
		// Check context before each ping.
		if ctx.Err() != nil {
			break
		}

		// Wait for the configured interval between pings (skip before first).
		if seq > 0 {
			if !waitForPingInterval(ctx, pingInterval) {
				break
			}
		}

		attemptCtx, cancel := icmpAttemptContext(ctx, pingCount-seq, pingInterval)
		rtt, sent, err := sendEcho(attemptCtx, seq)
		cancel()
		if sent {
			actualSent++
		}
		if err != nil {
			continue
		}

		received++
		totalRTT += rtt
		rttSeconds := rtt.Seconds()
		totalRTTSquared += rttSeconds * rttSeconds
	}

	if actualSent == 0 {
		result.PacketLoss = 1.0
		result.Error = "all ICMP echo requests timed out or failed"
		return result
	}
	result.PacketLoss = float64(actualSent-received) / float64(actualSent)

	if received == 0 {
		result.Error = "all ICMP echo requests timed out or failed"
		return result
	}

	result.ICMPRepliesObserved = received
	result.Success = true
	result.ICMPAvgRTT = totalRTT / time.Duration(received)
	if received >= 2 {
		avg := result.ICMPAvgRTT.Seconds()
		variance := totalRTTSquared/float64(received) - avg*avg
		if variance < 0 {
			variance = 0
		}
		result.ICMPStddevRTT = time.Duration(math.Sqrt(variance) * float64(time.Second))
	}

	return result
}

// Reserve the gaps between the pings that can still fit, then share the rest
// equally. Recalculate after every reply so later pings can use unused time.
func icmpAttemptContext(ctx context.Context, remaining int, interval time.Duration) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok || remaining == 1 {
		return ctx, func() {}
	}
	left := time.Until(deadline)
	count := time.Duration(remaining)
	if left > 0 && interval > 0 {
		// Bound the count before multiplying to avoid duration overflow.
		count = min(count, 1+(left-1)/interval)
		left -= (count - 1) * interval
	}
	return context.WithTimeout(ctx, left/count)
}

func waitForPingInterval(ctx context.Context, interval time.Duration) bool {
	timer := time.NewTimer(interval)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// sendEcho sends a single ICMP echo request and waits for the reply.
// It returns the round-trip time, whether the request was sent, or an error.
//
// The per-ping deadline is derived from the context. If the context has a
// deadline, that is used; otherwise a 5-second fallback is applied.
//
// With udp4 sockets the kernel manages ICMP IDs and filters replies per
// socket, so crosstalk with other ICMP traffic on the host is eliminated.
func sendEcho(
	ctx context.Context,
	conn net.PacketConn,
	dst *net.IPAddr,
	id, seq int,
) (rtt time.Duration, sent bool, err error) {
	// Build the ICMP echo request message.
	msg := &icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Code: 0,
		Body: &icmp.Echo{
			ID:   id,
			Seq:  seq,
			Data: make([]byte, 56), // standard 64-byte ping (8 header + 56 payload)
		},
	}

	msgBytes, err := msg.Marshal(nil)
	if err != nil {
		return 0, false, fmt.Errorf("marshal icmp: %w", err)
	}

	// Derive a per-ping deadline from the context.
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(5 * time.Second)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return 0, false, fmt.Errorf("set deadline: %w", err)
	}

	// udp4 sockets require *net.UDPAddr as the destination.
	udpDst := &net.UDPAddr{IP: dst.IP}

	start := time.Now()
	if _, err := conn.WriteTo(msgBytes, udpDst); err != nil {
		return 0, false, fmt.Errorf("write icmp: %w", err)
	}
	sent = true

	// Read replies until we find our echo reply or the deadline expires.
	// With udp4 the kernel filters replies per socket, so we only receive
	// responses to our own echo requests. We still verify Seq and peer
	// as a sanity check.
	readBuf := make([]byte, 1500)
	for {
		if ctx.Err() != nil {
			return 0, sent, ctx.Err()
		}

		n, peer, err := conn.ReadFrom(readBuf)
		if err != nil {
			return 0, sent, fmt.Errorf("read icmp: %w", err)
		}
		elapsed := time.Since(start)

		// Parse the ICMP message (protocol 1 = ICMPv4).
		reply, err := icmp.ParseMessage(1, readBuf[:n])
		if err != nil {
			continue
		}

		// Only accept echo replies matching our sequence number.
		if reply.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		echo, ok := reply.Body.(*icmp.Echo)
		if !ok {
			continue
		}
		if echo.Seq != seq {
			continue
		}

		// Verify the peer matches our destination. With udp4 sockets,
		// ReadFrom returns a *net.UDPAddr ("ip:port") while dst is a
		// *net.IPAddr ("ip"). Compare only the IP portion so the check
		// works regardless of the net.Addr concrete type.
		var peerIP net.IP
		switch a := peer.(type) {
		case *net.UDPAddr:
			peerIP = a.IP
		case *net.IPAddr:
			peerIP = a.IP
		}
		if peerIP == nil || !peerIP.Equal(dst.IP) {
			continue
		}

		return elapsed, sent, nil
	}
}
