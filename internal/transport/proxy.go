package transport

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
)

var (
	// ErrInvalidProxyURL dikembalikan saat format URL proxy tidak valid atau memuat karakter kontrol.
	ErrInvalidProxyURL = errors.New("http.proxy_url tidak valid")
	// ErrUnsupportedProxyScheme dikembalikan saat skema proxy bukan http atau https (mis. socks5).
	ErrUnsupportedProxyScheme = errors.New("skema proxy tidak didukung (hanya http/https)")
)

// ProxyInfo menandai status proxy dan apakah pinning DNS lokal masih aktif.
type ProxyInfo struct {
	Enabled               bool   `json:"enabled"`
	RedactedURL           string `json:"redacted_url,omitempty"`
	LocalDNSPinningActive bool   `json:"local_dns_pinning_active"`
}

// ParseProxy memvalidasi URL proxy HTTP/HTTPS tanpa memantulkan kredensial ke pesan error.
// Bila proxy aktif, resolusi DNS berpindah ke proxy sehingga LocalDNSPinningActive bernilai false.
func ParseProxy(raw string) (*url.URL, ProxyInfo, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, ProxyInfo{
			Enabled:               false,
			LocalDNSPinningActive: true,
		}, nil
	}
	if hasControlBytes(trimmed) {
		return nil, ProxyInfo{}, ErrInvalidProxyURL
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, ProxyInfo{}, ErrInvalidProxyURL
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, ProxyInfo{}, ErrUnsupportedProxyScheme
	}
	if u.Hostname() == "" {
		return nil, ProxyInfo{}, ErrInvalidProxyURL
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, ProxyInfo{}, ErrInvalidProxyURL
		}
	}
	return u, ProxyInfo{
		Enabled:               true,
		RedactedURL:           u.Redacted(),
		LocalDNSPinningActive: false,
	}, nil
}
