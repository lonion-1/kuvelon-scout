package transport

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

const (
	// DefaultUserAgent dipakai bila program tidak menentukan User-Agent khusus di TOML privat.
	DefaultUserAgent = "kuvelon-scout/0.1"
	defaultAccept    = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
)

// ErrInvalidHeader dikembalikan saat format atau nama header melanggar batas keamanan HTTP.
var ErrInvalidHeader = errors.New("header tidak valid")

// Header yang dilarang disetel manual demi mencegah request smuggling atau desync koneksi.
var forbiddenMandatoryHeaders = map[string]bool{
	"connection":        true,
	"content-length":    true,
	"proxy-connection":  true,
	"te":                true,
	"trailer":           true,
	"transfer-encoding": true,
	"upgrade":           true,
}

func isHTTPTokenChar(b byte) bool {
	if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
		return true
	}
	switch b {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	default:
		return false
	}
}

func isValidHeaderName(name string) bool {
	if name == "" || len(name) > 128 {
		return false
	}
	for i := 0; i < len(name); i++ {
		if !isHTTPTokenChar(name[i]) {
			return false
		}
	}
	return true
}

func hasControlBytes(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 0x20 && c != '\t') || c == 0x7f {
			return true
		}
	}
	return false
}

// ParseHeaderLines mem-parse daftar header gaya ProjectDiscovery ("Nama: Nilai").
// Pesan error sengaja tidak memantulkan nilai header karena bisa memuat token program.
func ParseHeaderLines(lines []string) (http.Header, error) {
	out := make(http.Header, len(lines))
	for i, raw := range lines {
		if hasControlBytes(raw) {
			return nil, fmt.Errorf("%w: karakter kontrol pada baris %d", ErrInvalidHeader, i+1)
		}
		name, val, ok := strings.Cut(raw, ":")
		if !ok {
			return nil, fmt.Errorf("%w: pemisah ':' hilang pada baris %d", ErrInvalidHeader, i+1)
		}
		name = strings.TrimSpace(name)
		val = strings.TrimSpace(val)
		if !isValidHeaderName(name) {
			return nil, fmt.Errorf("%w: nama header tidak valid pada baris %d", ErrInvalidHeader, i+1)
		}
		if forbiddenMandatoryHeaders[strings.ToLower(name)] {
			return nil, fmt.Errorf("%w: header %s tidak boleh dioverride", ErrInvalidHeader, strings.ToLower(name))
		}
		if strings.EqualFold(name, "host") {
			return nil, fmt.Errorf("%w: header host tidak boleh dioverride", ErrInvalidHeader)
		}
		out.Add(name, val)
	}
	return out, nil
}

// HeaderPolicy menyimpan User-Agent dan header wajib program yang selalu menang atas header pemanggil.
type HeaderPolicy struct {
	userAgent string
	mandatory http.Header
}

// NewHeaderPolicy memvalidasi dan membuat salinan defensif kebijakan header.
func NewHeaderPolicy(userAgent string, lines []string) (*HeaderPolicy, error) {
	ua := strings.TrimSpace(userAgent)
	if ua == "" {
		ua = DefaultUserAgent
	}
	if len(ua) > 256 || hasControlBytes(ua) {
		return nil, fmt.Errorf("%w: user-agent tidak valid", ErrInvalidHeader)
	}
	mandatory, err := ParseHeaderLines(lines)
	if err != nil {
		return nil, err
	}
	return &HeaderPolicy{
		userAgent: ua,
		mandatory: mandatory,
	}, nil
}

// Apply menerapkan header default aman lalu menimpanya dengan User-Agent dan header wajib program.
func (p *HeaderPolicy) Apply(req *http.Request) {
	if req == nil {
		return
	}
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", defaultAccept)
	}
	// Selalu minta gzip secara eksplisit agar dekompresi dan batas anti-gzip-bomb dikontrol Client.
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("User-Agent", p.userAgent)

	for k, vals := range p.mandatory {
		cp := make([]string, len(vals))
		copy(cp, vals)
		req.Header[k] = cp
	}
}
