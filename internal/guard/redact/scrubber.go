package redact

import (
	"net/http"
	"strings"
)

const maxScrubDepth = 16

// Config menyimpan daftar allowlist dan denylist tambahan dari file TOML eksternal.
type Config struct {
	HeaderAllowlist []string
	QueryAllowlist  []string
	ExtraDenylist   []string
}

// Scrubber melakukan pass redaksi terakhir sebelum data ditulis ke event atau log.
// Aman dipakai serentak setelah diinisialisasi karena seluruh map bersifat read-only.
type Scrubber struct {
	headerAllow map[string]bool
	queryAllow  map[string]bool
	extraDeny   map[string]bool
}

// New membangun Scrubber dengan salinan defensif dari Config.
func New(cfg Config) *Scrubber {
	return &Scrubber{
		headerAllow: buildKeySet(cfg.HeaderAllowlist),
		queryAllow:  buildKeySet(cfg.QueryAllowlist),
		extraDeny:   buildKeySet(cfg.ExtraDenylist),
	}
}

// Default membangun Scrubber dengan allowlist bawaan yang aman (fail-closed untuk key asing).
func Default() *Scrubber {
	return New(Config{
		HeaderAllowlist: defaultHeaderAllowlist,
		QueryAllowlist:  defaultQueryAllowlist,
	})
}

// ScrubAllow menyaring map header berdasarkan allowlist dan denylist sensitif.
func ScrubAllow(in map[string]string, allowlist []string) map[string]string {
	return HeaderMap(in, allowlist)
}

// ScrubText menyensor pola secret di dalam string bebas.
func (s *Scrubber) ScrubText(text string) string {
	return ScrubString(text)
}

// ScrubHeaders menyaring http.Header sesuai kebijakan Scrubber.
func (s *Scrubber) ScrubHeaders(h http.Header) map[string]string {
	return headersWithExtra(h, s.headerAllow, s.extraDeny)
}

// ScrubHeaderMap menyaring map header datar sesuai kebijakan Scrubber.
func (s *Scrubber) ScrubHeaderMap(in map[string]string) map[string]string {
	return headerMapWithSets(in, s.headerAllow, s.extraDeny)
}

// ScrubURL menyaring userinfo, fragment, dan parameter query pada URL.
func (s *Scrubber) ScrubURL(rawURL string) (string, error) {
	return filterURLQueryWithSets(rawURL, s.queryAllow, s.extraDeny)
}

// ScrubAny menyensor string/slice/map bersarang secara rekursif dengan batas kedalaman.
func (s *Scrubber) ScrubAny(v any) any {
	return s.scrubAnyDepth(v, 0)
}

func (s *Scrubber) isSensitiveKey(key string) bool {
	norm := strings.ToLower(strings.TrimSpace(key))
	return sensitiveHeaderDenylist[norm] || sensitiveQueryDenylist[norm] || s.extraDeny[norm]
}

func (s *Scrubber) scrubAnyDepth(v any, depth int) any {
	if depth >= maxScrubDepth {
		return "[TRUNCATED]"
	}
	switch x := v.(type) {
	case string:
		return ScrubString(x)
	case []string:
		out := make([]string, len(x))
		for i, item := range x {
			out[i] = ScrubString(item)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(x))
		for k, val := range x {
			if s.isSensitiveKey(k) {
				out[k] = RedactedValue
			} else {
				out[k] = ScrubString(val)
			}
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if s.isSensitiveKey(k) {
				out[k] = RedactedValue
			} else {
				out[k] = s.scrubAnyDepth(val, depth+1)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = s.scrubAnyDepth(item, depth+1)
		}
		return out
	default:
		return v
	}
}
