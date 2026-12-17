// Command kuvelon-scout adalah entrypoint wiring penuh internal/*:
// cli -> config -> scope bundle bertanda tangan -> netguard/scope guard ->
// robots -> probe.Runner -> sink JSONL (stdout/file) -> health manifest.
// Seluruh kebijakan keamanan hidup di internal/*; file ini hanya adapter.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/lonion-1/kuvelon-scout/internal/cli"
	"github.com/lonion-1/kuvelon-scout/internal/config"
	"github.com/lonion-1/kuvelon-scout/internal/events"
	"github.com/lonion-1/kuvelon-scout/internal/guard/netguard"
	"github.com/lonion-1/kuvelon-scout/internal/guard/scope"
	"github.com/lonion-1/kuvelon-scout/internal/health"
	"github.com/lonion-1/kuvelon-scout/internal/probe"
	"github.com/lonion-1/kuvelon-scout/internal/transport"
	"github.com/lonion-1/kuvelon-scout/internal/transport/robots"
)

const (
	toolName          = "kuvelon-scout"
	scopePubkeyEnv    = "KUVELON_SCOPE_PUBKEY"
	maxScopeFileBytes = 1 << 20 // 1 MiB, sama dengan batas config TOML
	robotsMaxBody     = 512 * 1024
)

// version dapat dioverride saat build: -ldflags "-X main.version=x.y.z".
var version = "0.1.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) (exitCode int) {
	started := time.Now().UTC()
	runID := newRunID(started)

	opts, err := cli.ParseFlags(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return cli.ExitOK
		}
		fmt.Fprintf(stderr, "%s: %v\n", toolName, err)
		return cli.ExitFatal
	}
	if opts.Version {
		fmt.Fprintf(stdout, "%s %s\n", toolName, version)
		return cli.ExitOK
	}

	// Health manifest ditulis best-effort di semua jalur keluar setelah
	// flag valid (termasuk gagal config/scope) bila path-nya diketahui.
	healthPath := opts.HealthFile
	var counts health.Counts
	killed := false
	manifestErrCode := ""
	defer func() {
		if healthPath == "" {
			return
		}
		m := health.BuildManifest(health.ManifestInput{
			RunID:       runID,
			Tool:        toolName,
			ToolVersion: version,
			StartedAt:   started,
			FinishedAt:  time.Now().UTC(),
			ExitCode:    exitCode,
			Killed:      killed,
			ErrorCode:   manifestErrCode,
			Counts:      counts,
		})
		if werr := health.WriteAtomic(healthPath, m); werr != nil {
			fmt.Fprintf(stderr, "%s: gagal menulis health manifest: %v\n", toolName, werr)
			if exitCode == cli.ExitOK {
				exitCode = cli.ExitFatal
			}
		}
	}()

	fail := func(errCode string, err error) int {
		manifestErrCode = errCode
		fmt.Fprintf(stderr, "%s: %v\n", toolName, err)
		return cli.ExitFatal
	}

	cfg, err := config.LoadRuntimeConfig(opts.ConfigFile)
	if err != nil {
		return fail("config_invalid", err)
	}
	if healthPath == "" {
		healthPath = strings.TrimSpace(cfg.Output.HealthFile)
	}
	cli.Banner(stderr, opts.Silent || cfg.Output.Silent)

	scopePath := firstNonEmpty(opts.ScopeFile, cfg.Scope.File)
	if scopePath == "" {
		return fail("scope_invalid", errors.New("file scope wajib diisi lewat -scope atau scope.file di TOML"))
	}
	bundle, err := loadScopeBundle(scopePath)
	if err != nil {
		return fail("scope_invalid", err)
	}
	if err := verifyScopeBundle(bundle, cfg.Scope.StrictSignature, os.Getenv(scopePubkeyEnv), time.Now()); err != nil {
		return fail("scope_invalid", err)
	}

	targets, err := cli.LoadTargets(opts.Targets, opts.ListFile, cli.DefaultMaxTargets)
	if err != nil {
		return fail("config_invalid", err)
	}

	sink, closeSink, err := newJSONLSink(opts, cfg, stdout)
	if err != nil {
		return fail("io_error", err)
	}

	// DialContext: SafeDialer mem-pin IP hasil cek netguard dan menolak
	// host di luar bundle pada setiap koneksi (termasuk redirect).
	// Bila proxy eksternal aktif, resolusi target terjadi di proxy sehingga
	// pinning lokal tidak berlaku (lihat netguard.SafeDialerConfig); scope
	// tetap ditegakkan ScopeChecker + RedirectGuard, dan dialer dibiarkan
	// nil agar transport memakai dialer bawaan ke proxy.
	var dialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	if strings.TrimSpace(cfg.HTTP.ProxyURL) == "" {
		dialContext = netguard.SafeDialer(netguard.SafeDialerConfig{
			DialTimeout: cfg.Timeout(),
			KeepAlive:   30 * time.Second,
			AllowHost:   bundle.Allows,
		})
	}
	redirectGuard := scope.RedirectGuard(bundle, scope.RedirectPolicy{
		MaxHop:             cfg.HTTP.MaxRedirects,
		AllowHTTPDowngrade: false,
	})

	var robotsChecker probe.RobotsChecker
	if cfg.Robots.Respect {
		rc, err := newRobotsChecker(cfg, bundle, dialContext, redirectGuard)
		if err != nil {
			_ = closeSink()
			return fail("config_invalid", err)
		}
		defer rc.CloseIdleConnections()
		robotsChecker = rc
	}

	metrics := health.NewMetrics()
	runner, err := probe.NewRunner(cfg, probe.RunDeps{
		Scope:         scopeChecker{bundle: bundle},
		Robots:        robotsChecker,
		Extractor:     responseExtractor{},
		Sink:          sink,
		Metrics:       metrics,
		ClassifyError: classifyError,
		Workers:       opts.Workers,
		DialContext:   dialContext,
		CheckRedirect: redirectGuard,
	})
	if err != nil {
		_ = closeSink()
		return fail("config_invalid", err)
	}

	ctx, stop := cli.WithShutdownSignals(context.Background())
	defer stop()

	summary := runner.Run(ctx, targets)
	counts = summary.Counts
	killed = summary.Killed

	closeErr := closeSink()
	if closeErr != nil {
		fmt.Fprintf(stderr, "%s: gagal menutup output JSONL: %v\n", toolName, closeErr)
	}
	partial := summary.HadErrors || summary.BudgetExhausted
	switch {
	case killed:
		manifestErrCode = "ctx_cancelled"
	case closeErr != nil:
		manifestErrCode = "io_error"
	case partial:
		manifestErrCode = "partial_errors"
	}
	return cli.ExitCodeFor(killed, closeErr != nil, partial)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func newRunID(started time.Time) string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%s-%d", started.Format("20060102T150405Z"), started.UnixNano())
	}
	return started.Format("20060102T150405Z") + "-" + hex.EncodeToString(b[:])
}

// loadScopeBundle membaca bundle scope JSON secara strict (unknown field
// ditolak, ukuran dibatasi) tanpa memantulkan isi file ke pesan error.
func loadScopeBundle(path string) (scope.Bundle, error) {
	f, err := os.Open(path)
	if err != nil {
		return scope.Bundle{}, fmt.Errorf("gagal membuka file scope: %w", err)
	}
	defer func() { _ = f.Close() }()

	dec := json.NewDecoder(io.LimitReader(f, maxScopeFileBytes+1))
	dec.DisallowUnknownFields()
	var bundle scope.Bundle
	if err := dec.Decode(&bundle); err != nil {
		return scope.Bundle{}, errors.New("file scope bukan bundle JSON yang valid")
	}
	// Tolak data berlebih setelah satu objek JSON (termasuk file > batas).
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return scope.Bundle{}, errors.New("file scope mengandung data berlebih")
	}
	if len(bundle.Hosts) == 0 {
		return scope.Bundle{}, errors.New("bundle scope tidak memuat host in-scope")
	}
	return bundle, nil
}

// verifyScopeBundle fail-closed: strict_signature mewajibkan pubkey env dan
// tanda tangan ed25519 valid; pubkey yang terpasang selalu diverifikasi
// walau tidak strict; bundle yang sudah kedaluwarsa selalu ditolak.
func verifyScopeBundle(bundle scope.Bundle, strict bool, pubkeyB64 string, now time.Time) error {
	pubkeyB64 = strings.TrimSpace(pubkeyB64)
	if strict && pubkeyB64 == "" {
		return fmt.Errorf("env %s wajib diisi saat scope.strict_signature=true", scopePubkeyEnv)
	}
	if pubkeyB64 != "" {
		if err := scope.Verify(bundle, pubkeyB64, now); err != nil {
			return fmt.Errorf("verifikasi bundle scope gagal: %w", err)
		}
		return nil
	}
	if !bundle.ExpiresAt.IsZero() && now.After(bundle.ExpiresAt) {
		return errors.New("bundle scope sudah kedaluwarsa")
	}
	return nil
}

// scopeChecker mengadaptasi Bundle.Allows ke kontrak probe.ScopeChecker.
type scopeChecker struct{ bundle scope.Bundle }

func (s scopeChecker) Allow(rawURL string) (bool, string) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false, "invalid_url"
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false, "scheme_not_allowed"
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" || !s.bundle.Allows(host) {
		return false, "out_of_scope"
	}
	return true, ""
}

// robotsChecker mengadaptasi transport/robots Cache+parser ke kontrak
// probe.RobotsChecker. Fetch /robots.txt memakai transport.Client aman yang
// sama jalurnya dengan probe (SafeDialer + RedirectGuard), di-cache per
// origin, dan di-singleflight agar worker paralel tidak menembak host yang
// sama berulang. Semantik RFC 9309: 4xx = tanpa batasan; 5xx/gagal fetch =
// error (Runner memblokir target, fail-closed) dan tidak di-cache.
type robotsChecker struct {
	cache  *robots.Cache
	client *transport.Client
	bundle scope.Bundle

	mu       sync.Mutex
	inflight map[string]chan struct{}
}

func newRobotsChecker(cfg config.RuntimeConfig, bundle scope.Bundle, dialContext func(ctx context.Context, network, addr string) (net.Conn, error), redirectGuard func(req *http.Request, via []*http.Request) error) (*robotsChecker, error) {
	cache, err := robots.NewCache(time.Duration(cfg.Robots.CacheTTLSeconds)*time.Second, cfg.Robots.MaxEntries)
	if err != nil {
		return nil, fmt.Errorf("konfigurasi cache robots: %w", err)
	}
	client, err := transport.NewClient(transport.ClientConfig{
		Timeout:              cfg.Timeout(),
		MaxRedirects:         cfg.HTTP.MaxRedirects,
		MaxBodyBytes:         robotsMaxBody,
		MaxDecompressedBytes: robotsMaxBody,
		FollowCookies:        false,
		InsecureTLS:          cfg.HTTP.InsecureTLS,
		ProxyURL:             cfg.HTTP.ProxyURL,
		UserAgent:            cfg.EffectiveUserAgent(),
		Headers:              cfg.HTTP.Headers,
		DialContext:          dialContext,
		CheckRedirect:        redirectGuard,
	})
	if err != nil {
		return nil, fmt.Errorf("konfigurasi client robots: %w", err)
	}
	return &robotsChecker{
		cache:    cache,
		client:   client,
		bundle:   bundle,
		inflight: make(map[string]chan struct{}),
	}, nil
}

func (r *robotsChecker) CloseIdleConnections() { r.client.CloseIdleConnections() }

func (r *robotsChecker) Allowed(ctx context.Context, rawURL, userAgent string) (bool, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return false, errors.New("url target robots tidak valid")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false, errors.New("skema target robots tidak diizinkan")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if !r.bundle.Allows(host) {
		return false, errors.New("host robots di luar scope")
	}
	origin := scheme + "://" + strings.ToLower(u.Host)
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}

	for {
		if rules, ok := r.cache.Get(origin); ok {
			return rules.Allowed(path), nil
		}
		// Singleflight per origin: satu worker fetch, sisanya menunggu
		// lalu membaca cache (atau mengulang bila fetch gagal).
		r.mu.Lock()
		if wait, flying := r.inflight[origin]; flying {
			r.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return false, ctx.Err()
			}
		}
		done := make(chan struct{})
		r.inflight[origin] = done
		r.mu.Unlock()

		rules, fetchErr := r.fetch(ctx, origin, userAgent)
		if fetchErr == nil {
			r.cache.Put(origin, rules)
		}
		r.mu.Lock()
		delete(r.inflight, origin)
		close(done)
		r.mu.Unlock()

		if fetchErr != nil {
			return false, fetchErr
		}
		return rules.Allowed(path), nil
	}
}

func (r *robotsChecker) fetch(ctx context.Context, origin, userAgent string) (robots.Rules, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/robots.txt", nil)
	if err != nil {
		return robots.Rules{}, errors.New("gagal menyusun request robots")
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return robots.Rules{}, fmt.Errorf("fetch robots gagal: %w", err)
	}
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return robots.ParseForAgent(string(resp.Body), userAgent), nil
	case resp.StatusCode >= 400 && resp.StatusCode < 500:
		// RFC 9309: robots tidak tersedia (4xx) = tanpa batasan.
		return robots.Rules{}, nil
	default:
		return robots.Rules{}, fmt.Errorf("fetch robots status %d", resp.StatusCode)
	}
}

// responseExtractor mengadaptasi fungsi pasif probe Batch 3 ke kontrak
// probe.ResponseExtractor. Ringkasan security.txt sengaja hanya hitungan
// dan status, tanpa menyalin nilai Contact/Policy mentah ke event.
type responseExtractor struct{}

func (responseExtractor) Extract(_ string, resp *transport.Response) probe.ExtractedMeta {
	if resp == nil {
		return probe.ExtractedMeta{}
	}
	body := string(resp.Body)
	meta := probe.ExtractedMeta{Title: probe.Title(body)}
	if waf := probe.DetectWAF(resp.StatusCode, resp.Headers, body); waf.Challenged {
		meta.WAF = waf.Provider
		meta.Extra = map[string]any{
			"waf_challenged": true,
			"waf_provider":   waf.Provider,
			"waf_reason":     waf.Reason,
		}
	}
	return meta
}

func (responseExtractor) SummarizeSecurityTxt(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	// Runner hanya memanggil ini untuk body 2xx dari /.well-known/security.txt;
	// kontrak interface tidak membawa Content-Type, jadi diasumsikan text/plain.
	st := probe.ParseSecurityTxt("text/plain", string(body), time.Now())
	if !st.Valid {
		return "valid=false"
	}
	summary := fmt.Sprintf("valid=true contacts=%d policy=%d canonical=%d expired=%v",
		len(st.Contacts), len(st.Policy), len(st.Canonical), st.Expired)
	if st.HasExpires {
		summary += " expires=" + st.Expires.UTC().Format(time.RFC3339)
	}
	return summary
}

func (responseExtractor) HashFavicon(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	mmh3, sha256Hex := probe.FaviconHashes(body)
	return fmt.Sprintf("mmh3=%d sha256=%s", mmh3, sha256Hex)
}

// classifyError memetakan error guard/transport ke kode simbolik aman.
// Blokir scope/netguard bersifat terminal (tidak di-retry); timeout dan
// error jaringan sesaat boleh di-retry lewat backoff+budget Runner.
func classifyError(err error) (code string, retryable bool, blockedStatus string) {
	if err == nil {
		return events.ErrCodeNone, false, ""
	}
	if errors.Is(err, netguard.ErrBlockedHost) ||
		errors.Is(err, netguard.ErrBlockedIP) ||
		errors.Is(err, netguard.ErrBlockedPort) ||
		errors.Is(err, netguard.ErrUnsupportedNetwork) ||
		errors.Is(err, netguard.ErrAmbiguousHost) ||
		errors.Is(err, netguard.ErrTooManyIPs) ||
		errors.Is(err, netguard.ErrNoIP) {
		return events.ErrCodeBlockedNetguard, false, "blocked_netguard"
	}
	// RedirectGuard mengembalikan error polos; kenali dari pesannya yang
	// stabil di internal/guard/scope/redirect.go.
	msg := err.Error()
	switch {
	case strings.Contains(msg, "redirect out of scope"):
		return events.ErrCodeBlockedScope, false, "blocked_scope"
	case strings.Contains(msg, "too many redirects"),
		strings.Contains(msg, "jumlah redirect melampaui batas"),
		strings.Contains(msg, "redirect scheme not allowed"),
		strings.Contains(msg, "redirect downgrade blocked"),
		strings.Contains(msg, "redirect port"):
		return events.ErrCodeRedirectLimit, false, ""
	}
	switch events.ClassifyError(err) {
	case events.ErrCodeTimeout:
		return events.ErrCodeTimeout, true, ""
	case events.ErrCodeNetwork, events.ErrCodeEOF:
		return events.ClassifyError(err), true, ""
	default:
		// Kosong = Runner memakai events.ClassifyError sebagai fallback.
		return "", false, ""
	}
}

// jsonlSink menulis ProbeRecord ke stdout dan/atau file lewat events writer.
// Keduanya independen: file dari -o/output.file, stdout bila -jsonl dan
// output.jsonl sama-sama aktif; minimal satu wajib aktif (fail-closed).
type jsonlSink struct {
	writers []interface{ WriteJSON(v any) error }
	closers []func() error
}

func (s *jsonlSink) Emit(rec probe.ProbeRecord) error {
	var errs []error
	for _, w := range s.writers {
		if err := w.WriteJSON(rec); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func validateRecord(v any) error {
	rec, ok := v.(probe.ProbeRecord)
	if !ok {
		return errors.New("payload event bukan ProbeRecord")
	}
	if rec.SchemaVersion != events.SchemaVersionV2 {
		return errors.New("schema_version event harus 2")
	}
	if !events.IsValidErrorCode(rec.ErrorCode) {
		return errors.New("error_code event tidak dikenal")
	}
	return nil
}

func newJSONLSink(opts cli.Options, cfg config.RuntimeConfig, stdout io.Writer) (probe.EventSink, func() error, error) {
	sink := &jsonlSink{}
	if outPath := firstNonEmpty(opts.OutputFile, cfg.Output.File); outPath != "" {
		fw, err := events.NewFileWriter(outPath, time.Duration(cfg.Output.FlushIntervalMS)*time.Millisecond, validateRecord)
		if err != nil {
			return nil, nil, fmt.Errorf("gagal membuka file output JSONL: %w", err)
		}
		sink.writers = append(sink.writers, fw)
		sink.closers = append(sink.closers, fw.Close)
	}
	if opts.JSONL && cfg.Output.JSONL {
		sw := events.NewStdoutWriter(stdout, validateRecord)
		sink.writers = append(sink.writers, sw)
		sink.closers = append(sink.closers, sw.Close)
	}
	if len(sink.writers) == 0 {
		return nil, nil, errors.New("output JSONL mati total: aktifkan -jsonl/output.jsonl atau isi -o/output.file")
	}
	closeFn := func() error {
		var errs []error
		for _, c := range sink.closers {
			if err := c(); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}
	return sink, closeFn, nil
}
