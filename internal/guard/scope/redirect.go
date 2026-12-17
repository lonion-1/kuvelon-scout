package scope

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
)

// RedirectPolicy menyimpan aturan validasi setiap hop redirect.
type RedirectPolicy struct {
	MaxHop             int
	AllowHTTPDowngrade bool
	AllowedPorts       map[int]bool
	OnHop              func(fromURL, toURL string, status int)
}

// sensitiveHeaders di-scrub otomatis saat redirect berpindah host.
var sensitiveHeaders = []string{
	"Authorization",
	"Proxy-Authorization",
	"Cookie",
	"X-Api-Key",
}

// RedirectGuard memvalidasi scheme, downgrade HTTPS->HTTP, port, batas hop,
// allowlist scope, menyapu header sensitif lintas host, dan mencatat redirect chain.
func RedirectGuard(b Bundle, p RedirectPolicy) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		// Di net/http Go, len(via) == 1 pada redirect pertama.
		if p.MaxHop >= 0 && len(via) > p.MaxHop {
			return errors.New("too many redirects")
		}

		scheme := strings.ToLower(req.URL.Scheme)
		if scheme != "http" && scheme != "https" {
			return errors.New("redirect scheme not allowed")
		}

		host := strings.TrimSuffix(strings.ToLower(req.URL.Hostname()), ".")
		if !b.Allows(host) {
			return errors.New("redirect out of scope")
		}

		portStr := req.URL.Port()
		if portStr != "" {
			portNum, err := strconv.Atoi(portStr)
			if err != nil || portNum < 1 || portNum > 65535 {
				return errors.New("redirect port invalid")
			}
			if len(p.AllowedPorts) > 0 && !p.AllowedPorts[portNum] {
				return errors.New("redirect port not allowed")
			}
		}

		if len(via) > 0 {
			prev := via[len(via)-1]
			prevScheme := strings.ToLower(prev.URL.Scheme)
			if !p.AllowHTTPDowngrade && prevScheme == "https" && scheme == "http" {
				return errors.New("redirect downgrade blocked")
			}
			prevHost := strings.TrimSuffix(strings.ToLower(prev.URL.Hostname()), ".")
			if prevHost != host {
				for _, h := range sensitiveHeaders {
					req.Header.Del(h)
				}
			}
			if p.OnHop != nil {
				status := 0
				if req.Response != nil {
					status = req.Response.StatusCode
				}
				p.OnHop(prev.URL.String(), req.URL.String(), status)
			}
		}

		return nil
	}
}
