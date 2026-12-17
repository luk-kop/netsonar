package probe

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"netsonar/internal/config"
)

func TestRedirectHeadersAllowed_Hosts(t *testing.T) {
	for _, tc := range []struct {
		initial, dest string
		want          bool
	}{
		{"EXAMPLE.org", "example.org:8443", true},
		{"example.org", "a.example.org", true},
		{"a.example.org", "example.org", false},
		{"example.org", "badexample.org", false},
		{"bücher.example", "xn--bcher-kva.example", true},
		{"[::1]", "[::1]:443", true},
		{"example.org", "[fe80::1%example.org]", false},
		{"[fe80::1%eth0]", "[fe80::1%eth1]", false},
	} {
		got := redirectHeadersAllowed(&url.URL{Host: tc.initial}, &url.URL{Host: tc.dest})
		if got != tc.want {
			t.Errorf("%s to %s: got %t, want %t", tc.initial, tc.dest, got, tc.want)
		}
	}
}

func TestStripSensitiveHeaders_ConfiguredNames(t *testing.T) {
	headers := map[string]string{
		"authorization": "a", "www-AUTHENTICATE": "b", "COOKIE": "c", "cookie2": "d",
		"proxy-authorization": "e", "proxy-authenticate": "f", "X-API-Key": "g", "X-Public": "h",
	}
	original := maps.Clone(headers)
	filtered := stripSensitiveHeaders(headers, []string{"x-api-key"})
	if !maps.Equal(filtered, map[string]string{"X-Public": "h"}) || !maps.Equal(original, headers) {
		t.Fatal("filter must preserve public headers and leave configuration intact")
	}
}

func TestHTTPRedirect_SensitiveHeadersAcrossChain(t *testing.T) {
	proxyAddr, cleanup := forwardingProxy(t, 0)
	defer cleanup()
	for _, route := range []string{"direct", "proxy"} {
		for _, kind := range []string{"http", "http_body"} {
			t.Run(route+"/"+kind, func(t *testing.T) {
				backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					want := r.URL.Path == "/start" || r.URL.Path == "/same"
					for _, key := range []string{"Authorization", "Cookie", "X-API-Key"} {
						if (r.Header.Get(key) != "") != want {
							t.Errorf("%s: %s presence should be %t", r.URL.Path, key, want)
						}
					}
					if r.Header.Get("X-Public") != "keep" {
						t.Errorf("%s: missing X-Public", r.URL.Path)
					}
					switch r.URL.Path {
					case "/start":
						http.Redirect(w, r, "/same", http.StatusFound)
					case "/same":
						http.Redirect(w, r, "http://"+strings.Replace(r.Host, "127.0.0.1", "localhost", 1)+"/away", http.StatusFound)
					case "/away":
						http.Redirect(w, r, "http://"+strings.Replace(r.Host, "localhost", "127.0.0.1", 1)+"/back", http.StatusFound)
					case "/back":
						_, _ = fmt.Fprint(w, "complete")
					default:
						http.NotFound(w, r)
					}
				}))
				defer backend.Close()
				var proxy *config.ResolvedProxyConfig
				if route == "proxy" {
					proxy = testResolvedProxy("http://" + proxyAddr)
				}
				var prober Prober
				if kind == "http" {
					prober = NewHTTPProber(false, true, proxy)
				} else {
					prober = NewHTTPBodyProber(false, true, proxy, "")
				}
				target := config.TargetConfig{Address: backend.URL + "/start", ProbeOpts: config.ProbeOptions{
					Headers:          map[string]string{"authorization": "test", "Cookie": "id=test", "X-API-Key": "test", "X-Public": "keep"},
					SensitiveHeaders: []string{"x-api-KEY"}, BodyMatchString: "complete", ExpectedStatusCodes: []int{200},
				}}
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				if res := prober.Probe(ctx, target); !res.Success {
					t.Fatalf("probe failed: %+v", res)
				}
			})
		}
	}
}
