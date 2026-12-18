package probe

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/lonion-1/kuvelon-scout/internal/health"
	"github.com/lonion-1/kuvelon-scout/internal/transport"
)

// Target menyimpan URL target yang sudah dinormalisasi beserta hostname untuk pembatasan per-host.
type Target struct {
	Raw  string
	URL  string
	Host string
}

// ExtractedMeta menyimpan metadata pasif hasil ekstraksi respons (disuplai adapter probe Batch 3).
type ExtractedMeta struct {
	Title       string
	WAF         string
	FaviconHash string
	SecurityTxt string
	Extra       map[string]any
}

// ProbeRecord adalah catatan hasil probing ter-redaksi yang dikirim ke EventSink.
type ProbeRecord struct {
	SchemaVersion int                   `json:"schema_version"`
	ObservedAt    time.Time             `json:"observed_at"`
	Program       string                `json:"program"`
	TargetURL     string                `json:"target_url"`
	FinalURL      string                `json:"final_url,omitempty"`
	Host          string                `json:"host"`
	ProbeStatus   string                `json:"probe_status"`
	StatusCode    int                   `json:"status_code,omitempty"`
	Proto         string                `json:"proto,omitempty"`
	ContentLength int64                 `json:"content_length,omitempty"`
	RawBytes      int64                 `json:"raw_bytes,omitempty"`
	Truncated     bool                  `json:"truncated,omitempty"`
	RedirectCount int                   `json:"redirect_count,omitempty"`
	DurationMS    int64                 `json:"duration_ms,omitempty"`
	Title         string                `json:"title,omitempty"`
	WAF           string                `json:"waf,omitempty"`
	SecurityTxt   string                `json:"security_txt,omitempty"`
	FaviconHash   string                `json:"favicon_hash,omitempty"`
	Headers       map[string]string     `json:"headers,omitempty"`
	TLS           *transport.TLSSummary `json:"tls,omitempty"`
	Proxy         transport.ProxyInfo   `json:"proxy"`
	ErrorCode     string                `json:"error_code,omitempty"`
	Attempts      int                   `json:"attempts,omitempty"`
	Extra         map[string]any        `json:"extra,omitempty"`
}

// ScopeChecker menjadi kontrak verifikasi in-scope (disambung ke internal/guard/scope di main.go).
type ScopeChecker interface {
	Allow(rawURL string) (allowed bool, reason string)
}

// RobotsChecker menjadi kontrak pengecekan robots.txt (disambung ke internal/transport/robots di main.go).
type RobotsChecker interface {
	Allowed(ctx context.Context, rawURL string, userAgent string) (bool, error)
}

// ResponseExtractor menjadi kontrak ekstraktor pasif (disambung ke fungsi probe Batch 3 di main.go).
type ResponseExtractor interface {
	Extract(rawURL string, resp *transport.Response) ExtractedMeta
	SummarizeSecurityTxt(body []byte) string
	HashFavicon(body []byte) string
}

// EventSink menerima ProbeRecord yang sudah melewati redaksi wajib.
type EventSink interface {
	Emit(rec ProbeRecord) error
}

// ErrorClassifier memetakan error khusus (mis. netguard/scope redirect) ke kode simbolik aman.
type ErrorClassifier func(err error) (code string, retryable bool, blockedStatus string)

// RunDeps menampung dependency eksternal Runner tanpa mengikat langsung signature Batch 1–3.
type RunDeps struct {
	Scope         ScopeChecker
	Robots        RobotsChecker
	Extractor     ResponseExtractor
	Sink          EventSink
	Metrics       *health.Metrics
	ClassifyError ErrorClassifier
	Workers       int
	// DialContext wajib diisi (SafeDialer netguard di produksi; net.Dialer hanya di unit test).
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// CheckRedirect opsional (RedirectGuard scope di produksi; nil = tolak seluruh redirect).
	CheckRedirect func(req *http.Request, via []*http.Request) error
	// Client opsional untuk injeksi khusus pengujian.
	Client *transport.Client
}

// RunSummary merangkum hasil akhir eksekusi Runner.
type RunSummary struct {
	Killed          bool
	BudgetExhausted bool
	HadErrors       bool
	Counts          health.Counts
}
