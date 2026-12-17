package probe

import (
	"net/http"
	"strings"
	"time"

	"github.com/lonion-1/kuvelon-scout/internal/events"
)

// FingerprintInput menampung data hasil probe satu target untuk dirakit ke events.Fingerprint.
type FingerprintInput struct {
	Status          int
	TLSIssuer       string
	TLSSAN          []string
	TLSExpiry       time.Time
	FinalURL        string
	Headers         http.Header
	HeaderAllowlist []string
	Body            string
	MaxTitleLen     int
	FaviconBytes    []byte
}

// BuildFingerprint membangun events.Fingerprint deterministik:
// menyaring hanya header stabil yang diizinkan (header volatil selalu dibuang),
// menormalisasi URL final, title, SAN TLS, dan menghitung hash favicon mmh3+sha256.
func BuildFingerprint(in FingerprintInput) (events.Fingerprint, error) {
	var canonical string
	if strings.TrimSpace(in.FinalURL) != "" {
		var err error
		canonical, err = CanonicalURL(in.FinalURL)
		if err != nil {
			return events.Fingerprint{}, err
		}
	}

	maxTitle := in.MaxTitleLen
	if maxTitle <= 0 {
		maxTitle = DefaultMaxTitleLen
	}

	allowlist := in.HeaderAllowlist
	if len(allowlist) == 0 {
		allowlist = events.StableHeaderAllowlist()
	}

	rawHeaders := make(map[string]string, len(in.Headers))
	for k, vals := range in.Headers {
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
			rawHeaders[strings.ToLower(strings.TrimSpace(k))] = strings.Join(joined, ", ")
		}
	}

	var mmh3 int32
	var favSHA string
	if len(in.FaviconBytes) > 0 {
		mmh3, favSHA = FaviconHashes(in.FaviconBytes)
	}

	var tlsExp string
	if !in.TLSExpiry.IsZero() {
		tlsExp = in.TLSExpiry.UTC().Format(time.RFC3339)
	}

	return events.Fingerprint{
		Status:            in.Status,
		TLSIssuer:         strings.Join(strings.Fields(in.TLSIssuer), " "),
		TLSSAN:            events.SortAndDedupStrings(in.TLSSAN),
		TLSExpiry:         tlsExp,
		FinalURLCanonical: canonical,
		FaviconMMH3:       mmh3,
		FaviconSHA256:     favSHA,
		Headers:           events.FilterStableHeadersWithAllowlist(rawHeaders, allowlist),
		TitleNormalized:   ExtractTitle(in.Body, maxTitle),
	}, nil
}
