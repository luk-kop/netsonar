package probe

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"netsonar/internal/config"
)

func TestHTTPBodyProber_ProxyInformationalResponses(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusEarlyHints)
		w.WriteHeader(http.StatusContinue)
		_, _ = fmt.Fprint(w, "ready")
	}))
	defer proxy.Close()

	target := config.TargetConfig{Address: "http://service.example/", ProbeOpts: config.ProbeOptions{
		ExpectedStatusCodes: []int{200}, BodyMatchString: "ready",
	}}
	p := NewHTTPBodyProber(false, false, testResolvedProxy(proxy.URL), "")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if got := p.Probe(ctx, target); !got.Success || got.StatusCode != 200 || !got.BodyMatch {
		t.Fatalf("expected final status and matching body, got %+v", got)
	}
}

func TestReadFinalProxyResponse_SwitchingProtocols(t *testing.T) {
	r := bufio.NewReader(strings.NewReader("HTTP/1.1 101 Switching Protocols\r\n\r\n"))
	resp, err := readFinalProxyResponse(r, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 101 {
		t.Fatalf("status = %d, want 101", resp.StatusCode)
	}
}

func TestHTTPProber_ProxyInterruptsBlockedIO(t *testing.T) {
	for _, tc := range []struct {
		name, address         string
		sendBody, cancelProbe bool
	}{
		{"cancel CONNECT", "https://service.example/", false, true},
		{"cancel response headers", "http://service.example/", false, true},
		{"cancel response body", "http://service.example/", true, true},
		{"truncate streaming body", "http://service.example/", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ready, release := make(chan struct{}), make(chan struct{})
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.sendBody {
					_, _ = fmt.Fprint(w, "stream")
					w.(http.Flusher).Flush()
				}
				close(ready)
				select {
				case <-release:
				case <-r.Context().Done():
				}
			}))
			defer proxy.Close()
			defer close(release)
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			target := config.TargetConfig{Address: tc.address}
			if !tc.cancelProbe {
				target.ProbeOpts.ResponseBodyLimitBytes = 3
			}
			p := NewHTTPProber(false, false, testResolvedProxy(proxy.URL))
			result := make(chan ProbeResult, 1)
			go func() { result <- p.Probe(ctx, target) }()
			select {
			case <-ready:
			case got := <-result:
				t.Fatalf("probe ended before proxy received request: %+v", got)
			case <-time.After(5 * time.Second):
				t.Fatal("proxy did not receive request")
			}
			if tc.cancelProbe {
				cancel()
			}
			select {
			case got := <-result:
				if tc.cancelProbe {
					if got.Success || got.Error == "" {
						t.Fatalf("expected cancellation failure, got %+v", got)
					}
				} else if !got.Success || !got.HTTPResponseTruncated {
					t.Fatalf("expected successful truncated response, got %+v", got)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("probe is still waiting for the peer")
			}
		})
	}
}
