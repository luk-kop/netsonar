package probe

import (
	"errors"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/http/httpguts"
)

// Match net/http's shouldCopyHeaderOnRedirect rule, including IDNs and scoped IPv6.
func redirectHeadersAllowed(initial, dest *url.URL) bool {
	if initial.Host == dest.Host {
		return true
	}
	parent, err1 := httpguts.PunycodeHostPort(initial.Hostname())
	host, err2 := httpguts.PunycodeHostPort(dest.Hostname())
	if err1 != nil || err2 != nil || !isASCIIHost(parent) || !isASCIIHost(host) {
		return false
	}
	parent, host = strings.ToLower(parent), strings.ToLower(host)
	return host == parent || (!strings.ContainsAny(host, ":%") && strings.HasSuffix(host, "."+parent))
}

func isASCIIHost(host string) bool {
	for i := range len(host) {
		if host[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// The direct client already strips its built-in sensitive headers. Its copier
// starts from the original request each time, so remember a previous removal.
func redirectPolicy(follow bool, extra []string) func(*http.Request, []*http.Request) error {
	if !follow {
		return func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	if len(extra) == 0 {
		return nil
	}
	strip := false
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= proxyRedirectLimit {
			return errors.New("stopped after 10 redirects")
		}
		strip = strip || !redirectHeadersAllowed(via[0].URL, req.URL)
		if strip {
			for _, name := range extra {
				req.Header.Del(name)
			}
		}
		return nil
	}
}

// Proxy redirects carry the filtered map forward for the rest of the chain.
func stripSensitiveHeaders(headers map[string]string, extra []string) map[string]string {
	out := maps.Clone(headers)
	for key := range headers {
		switch http.CanonicalHeaderKey(key) {
		case "Authorization", "Www-Authenticate", "Cookie", "Cookie2", "Proxy-Authorization", "Proxy-Authenticate":
			delete(out, key)
		default:
			for _, name := range extra {
				if strings.EqualFold(name, key) {
					delete(out, key)
					break
				}
			}
		}
	}
	return out
}
