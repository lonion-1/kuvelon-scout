package config

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/lonion-1/kuvelon-scout/internal/guard/redact"
	"github.com/lonion-1/kuvelon-scout/internal/transport"
	"github.com/lonion-1/kuvelon-scout/internal/transport/ratelimit"
)

const (
	maxBudgetCap            = 1_000_000
	maxBodyBytesLimit       = 16 * 1024 * 1024
	maxDecompressedLimit    = 32 * 1024 * 1024
	minBodyBytesLimit       = 1024
	maxHTTPTimeoutSeconds   = 60
	maxRedirectsLimit       = 10
	maxRetriesLimit         = 5
	maxRetryAfterLimitSecs  = 120
	maxRobotsCacheTTLSecs   = 86400
	minRobotsCacheTTLSecs   = 60
	maxRobotsCacheEntries   = 50000
	minRobotsCacheEntries   = 16
	maxFlushIntervalMSLimit = 10000
)

var reProgramName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// RuntimeConfig merepresentasikan file TOML eksternal bergaya ProjectDiscovery (disimpan di repo privat).
// Sengaja menggunakan nama terpisah agar tidak bertabrakan dengan Policy pada config.go.
type RuntimeConfig struct {
	Program  ProgramConfig  `json:"program"`
	Scope    ScopeConfig    `json:"scope"`
	Rate     RateConfig     `json:"rate"`
	Retry    RetryConfig    `json:"retry"`
	Breaker  BreakerConfig  `json:"breaker"`
	HTTP     HTTPConfig     `json:"http"`
	Robots   RobotsConfig   `json:"robots"`
	Security SecurityConfig `json:"security"`
	Redact   RedactConfig   `json:"redact"`
	Output   OutputConfig   `json:"output"`
}

type ProgramConfig struct {
	Name    string `json:"name"`
	Contact string `json:"contact,omitempty"`
}

type ScopeConfig struct {
	File            string `json:"file,omitempty"`
	AllowSubdomains bool   `json:"allow_subdomains"`
	StrictSignature bool   `json:"strict_signature"`
}

type RateConfig struct {
	HostRPS            float64 `json:"host_rps"`
	ProgramRPS         float64 `json:"program_rps"`
	GlobalRPS          float64 `json:"global_rps"`
	MaxRequestsProgram int     `json:"max_requests_program"`
	MaxRequestsRun     int     `json:"max_requests_run"`
}

type RetryConfig struct {
	MaxRetries        int  `json:"max_retries"`
	BaseDelayMS       int  `json:"base_delay_ms"`
	MaxDelayMS        int  `json:"max_delay_ms"`
	RespectRetryAfter bool `json:"respect_retry_after"`
	MaxRetryAfterS    int  `json:"max_retry_after_s"`
}

type BreakerConfig struct {
	ErrorThreshold    int    `json:"error_threshold"`
	CooldownSeconds   int    `json:"cooldown_seconds"`
	HalfOpenMaxProbes int    `json:"half_open_max_probes"`
	KillSwitchFile    string `json:"kill_switch_file,omitempty"`
}

type HTTPConfig struct {
	UserAgent            string   `json:"user_agent"`
	Headers              []string `json:"headers,omitempty"`
	TimeoutSeconds       int      `json:"timeout_seconds"`
	MaxRedirects         int      `json:"max_redirects"`
	MaxBodyBytes         int      `json:"max_body_bytes"`
	MaxDecompressedBytes int      `json:"max_decompressed_bytes"`
	FollowCookies        bool     `json:"follow_cookies"`
	ProxyURL             string   `json:"proxy_url,omitempty"`
	InsecureTLS          bool     `json:"insecure_tls"`
}

type RobotsConfig struct {
	Respect         bool `json:"respect"`
	CacheTTLSeconds int  `json:"cache_ttl_seconds"`
	MaxEntries      int  `json:"max_entries"`
}

type SecurityConfig struct {
	FetchSecurityTxt bool `json:"fetch_security_txt"`
	FetchFavicon     bool `json:"fetch_favicon"`
	DetectWAF        bool `json:"detect_waf"`
}

// RedactConfig hanya mengizinkan penambahan allowlist/denylist; redaksi tidak dapat dimatikan lewat TOML.
type RedactConfig struct {
	HeaderAllowlist []string `json:"header_allowlist"`
	QueryAllowlist  []string `json:"query_allowlist"`
	ExtraDenylist   []string `json:"extra_denylist,omitempty"`
}

type OutputConfig struct {
	JSONL           bool   `json:"jsonl"`
	Silent          bool   `json:"silent"`
	File            string `json:"file,omitempty"`
	HealthFile      string `json:"health_file,omitempty"`
	FlushIntervalMS int    `json:"flush_interval_ms"`
}

// DefaultRuntimeConfig mengembalikan konfigurasi dasar aman dengan salinan defensif slice.
func DefaultRuntimeConfig() RuntimeConfig {
	return RuntimeConfig{
		Scope: ScopeConfig{
			AllowSubdomains: false,
			StrictSignature: true,
		},
		Rate: RateConfig{
			HostRPS:            0.5,
			ProgramRPS:         2.0,
			GlobalRPS:          4.0,
			MaxRequestsProgram: 1000,
			MaxRequestsRun:     5000,
		},
		Retry: RetryConfig{
			MaxRetries:        2,
			BaseDelayMS:       500,
			MaxDelayMS:        10000,
			RespectRetryAfter: true,
			MaxRetryAfterS:    30,
		},
		Breaker: BreakerConfig{
			ErrorThreshold:    5,
			CooldownSeconds:   30,
			HalfOpenMaxProbes: 1,
		},
		HTTP: HTTPConfig{
			UserAgent:            transport.DefaultUserAgent,
			TimeoutSeconds:       15,
			MaxRedirects:         5,
			MaxBodyBytes:         2 * 1024 * 1024,
			MaxDecompressedBytes: 8 * 1024 * 1024,
			FollowCookies:        false,
			InsecureTLS:          false,
		},
		Robots: RobotsConfig{
			Respect:         true,
			CacheTTLSeconds: 3600,
			MaxEntries:      1024,
		},
		Security: SecurityConfig{
			FetchSecurityTxt: true,
			FetchFavicon:     true,
			DetectWAF:        true,
		},
		Redact: RedactConfig{
			HeaderAllowlist: redact.DefaultHeaderAllowlist(),
			QueryAllowlist:  redact.DefaultQueryAllowlist(),
		},
		Output: OutputConfig{
			JSONL:           true,
			Silent:          false,
			FlushIntervalMS: 500,
		},
	}
}

// EffectiveUserAgent menyusun User-Agent final (menambahkan info contact bila diisi di TOML privat).
func (c RuntimeConfig) EffectiveUserAgent() string {
	ua := strings.TrimSpace(c.HTTP.UserAgent)
	if ua == "" {
		ua = transport.DefaultUserAgent
	}
	contact := strings.TrimSpace(c.Program.Contact)
	if contact != "" && !strings.Contains(ua, contact) {
		cand := fmt.Sprintf("%s (+%s)", ua, contact)
		if len(cand) <= 256 {
			return cand
		}
	}
	return ua
}

// Timeout mengembalikan durasi timeout HTTP.
func (c RuntimeConfig) Timeout() time.Duration {
	return time.Duration(c.HTTP.TimeoutSeconds) * time.Second
}

// Validate memeriksa seluruh batas keamanan, cap RPS, format header, dan URL proxy secara fail-closed.
func (c *RuntimeConfig) Validate() error {
	if c == nil {
		return errors.New("konfigurasi kosong")
	}

	c.Program.Name = strings.TrimSpace(c.Program.Name)
	if !reProgramName.MatchString(c.Program.Name) {
		return errors.New("program.name wajib diisi (huruf/angka/._-, maksimal 64 karakter)")
	}
	c.Program.Contact = strings.TrimSpace(c.Program.Contact)
	if strings.ContainsAny(c.Program.Contact, "\r\n") || len(c.Program.Contact) > 128 {
		return errors.New("program.contact tidak valid")
	}

	if err := validateRPS("rate.host_rps", c.Rate.HostRPS, ratelimit.MaxHostRPS); err != nil {
		return err
	}
	if err := validateRPS("rate.program_rps", c.Rate.ProgramRPS, ratelimit.MaxProgramRPS); err != nil {
		return err
	}
	if err := validateRPS("rate.global_rps", c.Rate.GlobalRPS, ratelimit.MaxGlobalRPS); err != nil {
		return err
	}
	if c.Rate.MaxRequestsProgram < 1 || c.Rate.MaxRequestsProgram > maxBudgetCap {
		return fmt.Errorf("rate.max_requests_program harus di antara 1..%d", maxBudgetCap)
	}
	if c.Rate.MaxRequestsRun < 1 || c.Rate.MaxRequestsRun > maxBudgetCap {
		return fmt.Errorf("rate.max_requests_run harus di antara 1..%d", maxBudgetCap)
	}

	if c.Retry.MaxRetries < 0 || c.Retry.MaxRetries > maxRetriesLimit {
		return fmt.Errorf("retry.max_retries harus di antara 0..%d", maxRetriesLimit)
	}
	if c.Retry.BaseDelayMS < 50 || c.Retry.BaseDelayMS > 30000 {
		return errors.New("retry.base_delay_ms harus di antara 50..30000")
	}
	if c.Retry.MaxDelayMS < c.Retry.BaseDelayMS || c.Retry.MaxDelayMS > 60000 {
		return errors.New("retry.max_delay_ms harus >= base_delay_ms dan <= 60000")
	}
	if c.Retry.MaxRetryAfterS < 0 || c.Retry.MaxRetryAfterS > maxRetryAfterLimitSecs {
		return fmt.Errorf("retry.max_retry_after_s harus di antara 0..%d", maxRetryAfterLimitSecs)
	}

	if c.Breaker.ErrorThreshold < 1 || c.Breaker.ErrorThreshold > 100 {
		return errors.New("breaker.error_threshold harus di antara 1..100")
	}
	if c.Breaker.CooldownSeconds < 1 || c.Breaker.CooldownSeconds > 600 {
		return errors.New("breaker.cooldown_seconds harus di antara 1..600")
	}
	if c.Breaker.HalfOpenMaxProbes < 1 || c.Breaker.HalfOpenMaxProbes > 5 {
		return errors.New("breaker.half_open_max_probes harus di antara 1..5")
	}

	if c.HTTP.TimeoutSeconds < 1 || c.HTTP.TimeoutSeconds > maxHTTPTimeoutSeconds {
		return fmt.Errorf("http.timeout_seconds harus di antara 1..%d", maxHTTPTimeoutSeconds)
	}
	if c.HTTP.MaxRedirects < 0 || c.HTTP.MaxRedirects > maxRedirectsLimit {
		return fmt.Errorf("http.max_redirects harus di antara 0..%d", maxRedirectsLimit)
	}
	if c.HTTP.MaxBodyBytes < minBodyBytesLimit || c.HTTP.MaxBodyBytes > maxBodyBytesLimit {
		return fmt.Errorf("http.max_body_bytes harus di antara %d..%d", minBodyBytesLimit, maxBodyBytesLimit)
	}
	if c.HTTP.MaxDecompressedBytes < c.HTTP.MaxBodyBytes || c.HTTP.MaxDecompressedBytes > maxDecompressedLimit {
		return fmt.Errorf("http.max_decompressed_bytes harus >= max_body_bytes dan <= %d", maxDecompressedLimit)
	}
	if _, err := transport.NewHeaderPolicy(c.EffectiveUserAgent(), c.HTTP.Headers); err != nil {
		return fmt.Errorf("konfigurasi http header: %w", err)
	}
	if _, _, err := transport.ParseProxy(c.HTTP.ProxyURL); err != nil {
		return err
	}

	if c.Robots.CacheTTLSeconds < minRobotsCacheTTLSecs || c.Robots.CacheTTLSeconds > maxRobotsCacheTTLSecs {
		return fmt.Errorf("robots.cache_ttl_seconds harus di antara %d..%d", minRobotsCacheTTLSecs, maxRobotsCacheTTLSecs)
	}
	if c.Robots.MaxEntries < minRobotsCacheEntries || c.Robots.MaxEntries > maxRobotsCacheEntries {
		return fmt.Errorf("robots.max_entries harus di antara %d..%d", minRobotsCacheEntries, maxRobotsCacheEntries)
	}

	if c.Output.FlushIntervalMS < 0 || c.Output.FlushIntervalMS > maxFlushIntervalMSLimit {
		return fmt.Errorf("output.flush_interval_ms harus di antara 0..%d", maxFlushIntervalMSLimit)
	}
	return nil
}

func validateRPS(name string, val, capVal float64) error {
	if math.IsNaN(val) || math.IsInf(val, 0) || val <= 0 {
		return fmt.Errorf("%s harus angka positif valid", name)
	}
	if val > capVal {
		return fmt.Errorf("%s melebihi batas keras %.1f", name, capVal)
	}
	return nil
}
