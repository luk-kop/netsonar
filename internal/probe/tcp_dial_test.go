package probe

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestSplitDialFamilies_ScopedIPv6(t *testing.T) {
	const scoped = "[fe80::1%eth0]:443"
	const ipv4 = "192.0.2.1:443"
	const mapped = "[::ffff:192.0.2.2]:443"
	for _, tc := range []struct {
		name     string
		targets  []string
		primary  []string
		fallback []string
	}{
		{"IPv6 first", []string{scoped, ipv4, mapped}, []string{scoped}, []string{ipv4, mapped}},
		{"IPv4 first", []string{ipv4, scoped, mapped}, []string{ipv4, mapped}, []string{scoped}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			primary, fallback := splitDialFamilies(tc.targets)
			if !slices.Equal(primary, tc.primary) || !slices.Equal(fallback, tc.fallback) {
				t.Fatalf("got primary %v, fallback %v; want %v, %v", primary, fallback, tc.primary, tc.fallback)
			}
		})
	}
}

func TestDialTCPHappyEyeballs_MultipleAddresses(t *testing.T) {
	for _, tc := range []struct {
		name           string
		first          string
		waitForTimeout bool
		wantElapsed    time.Duration
	}{
		{"silent IPv4 then reachable IPv4", "192.0.2.1:80", true, 100 * time.Millisecond},
		{"refused IPv6 then reachable IPv4", "[2001:db8::1]:80", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
				defer cancel()
				start := time.Now()
				client, server := net.Pipe()
				defer func() { _ = client.Close() }()
				defer func() { _ = server.Close() }()
				dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
					if addr == tc.first {
						if tc.waitForTimeout {
							<-ctx.Done()
							return nil, ctx.Err()
						}
						return nil, errors.New("connection refused")
					}
					return client, ctx.Err()
				}
				conn, err := dialTCPHappyEyeballs(ctx, dial, []string{tc.first, "192.0.2.2:80"})
				if err != nil || conn != client || time.Since(start) != tc.wantElapsed {
					t.Fatalf("dial returned %v, %v after %v; want success after %v", conn, err, time.Since(start), tc.wantElapsed)
				}
			})
		})
	}
}

func TestDialTCPHappyEyeballs_ClosesSecondSuccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first, firstPeer := net.Pipe()
		defer func() { _ = firstPeer.Close() }()
		second, secondPeer := net.Pipe()
		defer func() { _ = secondPeer.Close() }()
		start := time.Now()
		dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
			if addr == "[::1]:80" {
				<-ctx.Done() // Simulate a successful connection racing with cancellation.
				return first, nil
			}
			return second, nil
		}
		conn, err := dialTCPHappyEyeballs(t.Context(), dial, []string{"[::1]:80", "127.0.0.1:80"})
		if err != nil || conn != second || time.Since(start) != happyEyeballsFallbackDelay {
			t.Fatalf("unexpected fallback result: %v, %v after %v", conn, err, time.Since(start))
		}
		defer func() { _ = conn.Close() }()
		if _, err := firstPeer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("expected losing connection to close: %v", err)
		}
	})
}

func TestDialTCPHappyEyeballs_Cancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		calls := make(chan string, 2)
		done := make(chan error, 1)
		go func() {
			_, err := dialTCPHappyEyeballs(ctx, func(ctx context.Context, _, addr string) (net.Conn, error) {
				calls <- addr
				<-ctx.Done()
				return nil, ctx.Err()
			}, []string{"[::1]:80", "127.0.0.1:80"})
			done <- err
		}()
		<-calls
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("unexpected error: %v", err)
		}
		synctest.Wait()
		if len(calls) != 0 {
			t.Fatal("started fallback after cancellation")
		}
	})
}
