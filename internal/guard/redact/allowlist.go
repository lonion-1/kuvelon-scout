package redact

import (
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// RedactedValue adalah penanda pengganti untuk nilai sensitif yang disensor.
const RedactedValue = "[REDACTED]"

// ErrInvalidURL dikembalikan saat URL kosong atau tidak dapat di-parse.
var ErrInvalidURL = errors.New("url tidak valid untuk redaksi")

var defaultHeaderAllowlist = []string{
	"content-type",
	"location",
	"server",
	"strict-transport-security",
	"via",
	"www-authenticate",
	"x-content-type-options",
	"x-frame-options",
	"x-powered-by",
}

var defaultQueryAllowlist = []string{
	"format",
	"lang",
	"page",
	"sort",
	"tab",
	"v",
	"version",
}

// Header sensitif yang selalu disensor walaupun ikut dimasukkan ke allowlist.
var sensitiveHeaderDenylist = map[string]bool{
	"authorization":        true,
	"private-token":        true,
	"proxy-authorization":  true,
	"cookie":               true,
	"set-cookie":           true,
	"x-amz-security-token": true,
	"x-api-key":            true,
	"x-auth-token":         true,
	"x-csrf-token":         true,
	"x-xsrf-token":         true,
}

// Parameter query sensitif yang selalu disensor nilainya.
var sensitiveQueryDenylist = map[string]bool{
	"access_token":         true,
	"api_key":              true,
	"apikey":               true,
	"auth":                 true,
	"authorization":        true,
	"client_secret":        true,
	"code":                 true,
	"csrf":                 true,
	"id_token":             true,
	"jwt":                  true,
	"key":                  true,
	"passwd":               true,
	"password":             true,
	"pwd":                  true,
	"refresh_token":        true,
	"secret":               true,
	"session":              true,
	"sessionid":            true,
	"sid":                  true,
	"sig":                  true,
	"signature":            true,
	"state":                true,
	"token":                true,
	"x-amz-credential":     true,
	"x-amz-security-token": true,
	"x-amz-signature":      true,
}

// DefaultHeaderAllowlist mengembalikan salinan daftar allowlist header aman bawaan.
func DefaultHeaderAllowlist() []string {
	out := make([]string, len(defaultHeaderAllowlist))
	copy(out, defaultHeaderAllowlist)
	return out
}

// DefaultQueryAllowlist mengembalikan salinan daftar allowlist query aman bawaan.
func DefaultQueryAllowlist() []string {
	out := make([]string, len(defaultQueryAllowlist))
	copy(out, defaultQueryAllowlist)
	return out
}

func buildKeySet(keys []string) map[string]bool {
	set := make(map[string]bool, len(keys))
	for _, k := range keys {
		norm := strings.ToLower(strings.TrimSpace(k))
		if norm != "" {
			set[norm] = true
		}
	}
	return set
}

func isSensitiveHeader(normKey string, extra map[string]bool) bool {
	return sensitiveHeaderDenylist[normKey] || extra[normKey]
}

func isSensitiveQuery(normKey string, extra map[string]bool) bool {
	return sensitiveQueryDenylist[normKey] || extra[normKey]
}

// Headers menyaring http.Header sesuai allowlist sambil memaksa penyensoran denylist sensitif.
func Headers(h http.Header, allowlist []string) map[string]string {
	return headersWithExtra(h, buildKeySet(allowlist), nil)
}

func headersWithExtra(h http.Header, allowSet, extraDeny map[string]bool) map[string]string {
	flat := make(map[string]string, len(h))
	for k, vals := range h {
		if len(vals) == 0 {
			continue
		}
		joined := make([]string, 0, len(vals))
		for _, v := range vals {
			norm := strings.Join(strings.Fields(v), " ")
			if norm != "" {
				joined = append(joined, norm)
			}
		}
		if len(joined) > 0 {
			flat[k] = strings.Join(joined, ", ")
		}
	}
	return headerMapWithSets(flat, allowSet, extraDeny)
}

// HeaderMap menyaring map header datar berdasarkan allowlist; denylist sensitif selalu menang.
func HeaderMap(in map[string]string, allowlist []string) map[string]string {
	return headerMapWithSets(in, buildKeySet(allowlist), nil)
}

func headerMapWithSets(in map[string]string, allowSet, extraDeny map[string]bool) map[string]string {
	out := make(map[string]string)
	for k, v := range in {
		normKey := strings.ToLower(strings.TrimSpace(k))
		if normKey == "" || !allowSet[normKey] {
			continue
		}
		if isSensitiveHeader(normKey, extraDeny) {
			out[normKey] = RedactedValue
			continue
		}
		normVal := strings.Join(strings.Fields(v), " ")
		if normVal == "" {
			continue
		}
		out[normKey] = ScrubString(normVal)
	}
	return out
}

// FilterURLQuery menghapus userinfo/fragment, menyensor nilai parameter sensitif,
// mempertahankan parameter di allowlist (dengan scrub pola secret), dan membuang parameter asing.
func FilterURLQuery(rawURL string, queryAllowlist []string) (string, error) {
	return filterURLQueryWithSets(rawURL, buildKeySet(queryAllowlist), nil)
}

func filterURLQueryWithSets(rawURL string, allowSet, extraDeny map[string]bool) (string, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return "", ErrInvalidURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}

	// Selalu buang kredensial userinfo dan fragment dari URL.
	u.User = nil
	u.Fragment = ""
	u.RawFragment = ""

	if u.RawQuery == "" {
		return u.String(), nil
	}

	parsedQuery, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", err
	}

	keys := make([]string, 0, len(parsedQuery))
	for k := range parsedQuery {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var parts []string
	for _, k := range keys {
		normKey := strings.ToLower(strings.TrimSpace(k))
		vals := parsedQuery[k]
		if isSensitiveQuery(normKey, extraDeny) {
			for range vals {
				parts = append(parts, url.QueryEscape(k)+"="+RedactedValue)
			}
			continue
		}
		if !allowSet[normKey] {
			continue
		}
		for _, v := range vals {
			if ContainsSecret(v) {
				parts = append(parts, url.QueryEscape(k)+"="+RedactedValue)
			} else {
				parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(v))
			}
		}
	}

	u.RawQuery = strings.Join(parts, "&")
	return u.String(), nil
}
