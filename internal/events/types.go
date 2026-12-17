package events

import (
	"errors"
	"sort"
	"strings"
	"time"
)

const (
	// SchemaVersionV2 adalah versi kontrak event scout-event.v2.
	SchemaVersionV2 = 2
	// FindingClassProbeCandidate dipakai HANYA bila probe berhasil tanpa blocked/WAF/error.
	FindingClassProbeCandidate = "probe_candidate"
)

var defaultStableHeaders = []string{
	"access-control-allow-origin",
	"content-security-policy",
	"content-type",
	"permissions-policy",
	"referrer-policy",
	"server",
	"strict-transport-security",
	"via",
	"www-authenticate",
	"x-aspnet-version",
	"x-content-type-options",
	"x-frame-options",
	"x-generator",
	"x-powered-by",
}

var volatileHeaderDenylist = map[string]bool{
	"age":              true,
	"cache-control":    true,
	"cf-ray":           true,
	"date":             true,
	"etag":             true,
	"expires":          true,
	"last-modified":    true,
	"nonce":            true,
	"set-cookie":       true,
	"x-amzn-requestid": true,
	"x-cache":          true,
	"x-correlation-id": true,
	"x-nonce":          true,
	"x-request-id":     true,
	"x-served-by":      true,
	"x-timer":          true,
	"x-trace-id":       true,
}

// Fingerprint adalah snapshot terstruktur hasil probe untuk diff di cmd/ingest lokal.
type Fingerprint struct {
	Status            int               `json:"status"`
	TLSIssuer         string            `json:"tls_issuer"`
	TLSSAN            []string          `json:"tls_san"`
	TLSExpiry         string            `json:"tls_expiry"`
	FinalURLCanonical string            `json:"final_url_canonical"`
	FaviconMMH3       int32             `json:"favicon_mmh3"`
	FaviconSHA256     string            `json:"favicon_sha256"`
	Headers           map[string]string `json:"headers"`
	TitleNormalized   string            `json:"title_normalized"`
}

// Event mengikuti kontrak ketat scout-event.v2 (di dalam ciphertext .tar.gz.age).
type Event struct {
	SchemaVersion int         `json:"schema_version"`
	EventID       string      `json:"event_id"`
	RunID         string      `json:"run_id"`
	TS            time.Time   `json:"ts"`
	Tool          string      `json:"tool"`
	ToolVersion   string      `json:"tool_version"`
	WatchID       string      `json:"watch_id"`
	Host          string      `json:"host"`
	ScopeStatus   string      `json:"scope_status"`
	HTTPStatus    int         `json:"http_status"`
	RetryAfterSec *int        `json:"retry_after_sec"`
	FindingsCount int         `json:"findings_count"`
	PipelineDone  bool        `json:"pipeline_done"`
	IsArchived    bool        `json:"is_archived"`
	AssetHash     string      `json:"asset_hash"`
	FindingClass  *string     `json:"finding_class"`
	EvidenceHash  string      `json:"evidence_hash"`
	WAFChallenge  bool        `json:"waf_challenge"`
	Blocked       bool        `json:"blocked"`
	Fingerprint   Fingerprint `json:"fingerprint"`
}

// StableHeaderAllowlist mengembalikan salinan daftar header stabil bawaan.
func StableHeaderAllowlist() []string {
	out := make([]string, len(defaultStableHeaders))
	copy(out, defaultStableHeaders)
	return out
}

// IsVolatileHeader mengecek apakah nama header tergolong dinamis/volatil.
func IsVolatileHeader(name string) bool {
	return volatileHeaderDenylist[strings.ToLower(strings.TrimSpace(name))]
}

// FilterStableHeaders menyaring map header memakai allowlist bawaan dan membuang header volatil.
func FilterStableHeaders(in map[string]string) map[string]string {
	return FilterStableHeadersWithAllowlist(in, defaultStableHeaders)
}

// FilterStableHeadersWithAllowlist menyaring header memakai allowlist kustom tetapi tetap memaksa denylist volatil.
func FilterStableHeadersWithAllowlist(in map[string]string, allowlist []string) map[string]string {
	allowed := make(map[string]bool, len(allowlist))
	for _, k := range allowlist {
		norm := strings.ToLower(strings.TrimSpace(k))
		if norm != "" && !volatileHeaderDenylist[norm] {
			allowed[norm] = true
		}
	}

	out := make(map[string]string)
	for k, v := range in {
		normKey := strings.ToLower(strings.TrimSpace(k))
		if normKey == "" || volatileHeaderDenylist[normKey] || !allowed[normKey] {
			continue
		}
		normVal := strings.Join(strings.Fields(v), " ")
		if normVal != "" {
			out[normKey] = normVal
		}
	}
	return out
}

// SortAndDedupStrings merapikan slice string (trim, buang kosong, urut, tanpa duplikat).
func SortAndDedupStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	tmp := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" {
			tmp = append(tmp, s)
		}
	}
	if len(tmp) == 0 {
		return []string{}
	}
	sort.Strings(tmp)
	out := tmp[:1]
	for _, s := range tmp[1:] {
		if s != out[len(out)-1] {
			out = append(out, s)
		}
	}
	return out
}

// ProbeCandidatePtr membantu membuat nilai pointer string probe_candidate.
func ProbeCandidatePtr() *string {
	v := FindingClassProbeCandidate
	return &v
}

// Validate memeriksa seluruh invariant kontrak scout-event.v2 sebelum ditulis ke stdout/arsip.
func (e Event) Validate() error {
	if e.SchemaVersion != SchemaVersionV2 {
		return errors.New("schema_version harus 2")
	}
	if strings.TrimSpace(e.EventID) == "" ||
		strings.TrimSpace(e.RunID) == "" ||
		strings.TrimSpace(e.WatchID) == "" ||
		strings.TrimSpace(e.Host) == "" ||
		strings.TrimSpace(e.Tool) == "" ||
		strings.TrimSpace(e.ScopeStatus) == "" ||
		strings.TrimSpace(e.AssetHash) == "" ||
		strings.TrimSpace(e.EvidenceHash) == "" {
		return errors.New("field wajib scout-event.v2 tidak boleh kosong")
	}
	if e.TS.IsZero() {
		return errors.New("ts wajib diisi")
	}
	if e.HTTPStatus < 0 || e.HTTPStatus > 599 {
		return errors.New("http_status di luar rentang 0..599")
	}
	if e.RetryAfterSec != nil && *e.RetryAfterSec < 0 {
		return errors.New("retry_after_sec tidak boleh negatif")
	}
	if e.FindingsCount < 0 {
		return errors.New("findings_count tidak boleh negatif")
	}
	if e.IsArchived {
		return errors.New("is_archived di dalam ciphertext wajib false")
	}
	if e.FindingClass != nil {
		if *e.FindingClass != FindingClassProbeCandidate {
			return errors.New("finding_class tidak dikenal")
		}
		if e.Blocked || e.WAFChallenge || e.HTTPStatus == 0 || e.HTTPStatus >= 400 {
			return errors.New("finding_class harus null saat blocked, waf_challenge, atau error")
		}
	}
	for k := range e.Fingerprint.Headers {
		if IsVolatileHeader(k) {
			return errors.New("fingerprint.headers mengandung header volatil")
		}
	}
	return nil
}
