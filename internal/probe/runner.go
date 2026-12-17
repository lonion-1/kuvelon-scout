package probe

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lonion-1/kuvelon-scout/internal/config"
	"github.com/lonion-1/kuvelon-scout/internal/events"
	"github.com/lonion-1/kuvelon-scout/internal/guard/redact"
	"github.com/lonion-1/kuvelon-scout/internal/health"
	"github.com/lonion-1/kuvelon-scout/internal/transport"
	"github.com/lonion-1/kuvelon-scout/internal/transport/ratelimit"
)

const (
	probeSchemaVersion = 2
	defaultWorkers     = 4
	maxWorkersCap      = 32
)

// Runner mengoordinasikan scope, robots, rate limit 3 lapis, retry, breaker, budget,
// ekstraksi metadata pasif, dan redaksi wajib sebelum record keluar ke EventSink.
type Runner struct {
	cfg         config.RuntimeConfig
	ua          string
	deps        RunDeps
	client      *transport.Client
	limiter     *ratelimit.Three
	backoff     *ratelimit.Backoff
	breaker     *ratelimit.Breaker
	budget      *ratelimit.Budget
	scrubber    *redact.Scrubber
	metrics     *health.Metrics
	workers     int
	syncedTrips atomic.Int64
	budgetStop  atomic.Bool
	hadErrors   atomic.Bool
	nowFn       func() time.Time
}

// NewRunner memvalidasi konfigurasi serta dependency secara fail-closed.
func NewRunner(cfg config.RuntimeConfig, deps RunDeps) (*Runner, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if deps.Scope == nil {
		return nil, errors.New("ScopeChecker wajib diisi (fail-closed)")
	}
	if deps.Sink == nil {
		return nil, errors.New("EventSink wajib diisi")
	}
	if cfg.Robots.Respect && deps.Robots == nil {
		return nil, errors.New("RobotsChecker wajib diisi saat robots.respect=true")
	}

	ua := cfg.EffectiveUserAgent()
	cli := deps.Client
	if cli == nil {
		var err error
		cli, err = transport.NewClient(transport.ClientConfig{
			Timeout:              cfg.Timeout(),
			MaxRedirects:         cfg.HTTP.MaxRedirects,
			MaxBodyBytes:         int64(cfg.HTTP.MaxBodyBytes),
			MaxDecompressedBytes: int64(cfg.HTTP.MaxDecompressedBytes),
			FollowCookies:        cfg.HTTP.FollowCookies,
			InsecureTLS:          cfg.HTTP.InsecureTLS,
			ProxyURL:             cfg.HTTP.ProxyURL,
			UserAgent:            ua,
			Headers:              cfg.HTTP.Headers,
			DialContext:          deps.DialContext,
			CheckRedirect:        deps.CheckRedirect,
		})
		if err != nil {
			return nil, err
		}
	}

	limiter, err := ratelimit.NewThree(cfg.Rate.HostRPS, cfg.Rate.ProgramRPS, cfg.Rate.GlobalRPS)
	if err != nil {
		return nil, err
	}
	backoff := ratelimit.NewBackoff(ratelimit.BackoffConfig{
		MaxRetries:        cfg.Retry.MaxRetries,
		BaseDelay:         time.Duration(cfg.Retry.BaseDelayMS) * time.Millisecond,
		MaxDelay:          time.Duration(cfg.Retry.MaxDelayMS) * time.Millisecond,
		RespectRetryAfter: cfg.Retry.RespectRetryAfter,
		MaxRetryAfter:     time.Duration(cfg.Retry.MaxRetryAfterS) * time.Second,
	})
	breaker := ratelimit.NewBreaker(ratelimit.BreakerConfig{
		ErrorThreshold:    cfg.Breaker.ErrorThreshold,
		Cooldown:          time.Duration(cfg.Breaker.CooldownSeconds) * time.Second,
		HalfOpenMaxProbes: cfg.Breaker.HalfOpenMaxProbes,
		KillSwitchFile:    cfg.Breaker.KillSwitchFile,
	})
	budget := ratelimit.NewBudget(ratelimit.BudgetConfig{
		MaxPerProgram: cfg.Rate.MaxRequestsProgram,
		MaxGlobal:     cfg.Rate.MaxRequestsRun,
	})
	scrubber := redact.New(redact.Config{
		HeaderAllowlist: cfg.Redact.HeaderAllowlist,
		QueryAllowlist:  cfg.Redact.QueryAllowlist,
		ExtraDenylist:   cfg.Redact.ExtraDenylist,
	})

	metrics := deps.Metrics
	if metrics == nil {
		metrics = health.NewMetrics()
	}
	workers := deps.Workers
	if workers <= 0 {
		workers = defaultWorkers
	}
	if workers > maxWorkersCap {
		workers = maxWorkersCap
	}

	return &Runner{
		cfg:      cfg,
		ua:       ua,
		deps:     deps,
		client:   cli,
		limiter:  limiter,
		backoff:  backoff,
		breaker:  breaker,
		budget:   budget,
		scrubber: scrubber,
		metrics:  metrics,
		workers:  workers,
		nowFn:    time.Now,
	}, nil
}

// Run memproses daftar target secara terkoordinasi hingga selesai, dibatalkan, kill-switch, atau budget habis.
func (r *Runner) Run(ctx context.Context, rawTargets []string) RunSummary {
	r.metrics.AddTargets(int64(len(rawTargets)))
	defer r.client.CloseIdleConnections()

	if len(rawTargets) == 0 {
		r.syncBreakerTrips()
		return RunSummary{Counts: r.metrics.Snapshot()}
	}

	workerCount := min(r.workers, len(rawTargets))
	jobs := make(chan string)
	var wg sync.WaitGroup
	wg.Add(workerCount)
	for range workerCount {
		go func() {
			defer wg.Done()
			for raw := range jobs {
				if ctx.Err() != nil || r.breaker.IsKilled() || r.budgetStop.Load() {
					return
				}
				r.runTarget(ctx, raw)
			}
		}()
	}

	for _, raw := range rawTargets {
		if ctx.Err() != nil || r.breaker.IsKilled() || r.budgetStop.Load() {
			break
		}
		select {
		case jobs <- raw:
		case <-ctx.Done():
			break
		}
	}
	close(jobs)
	wg.Wait()

	r.syncBreakerTrips()
	return RunSummary{
		Killed:          r.breaker.IsKilled() || ctx.Err() != nil,
		BudgetExhausted: r.budgetStop.Load(),
		HadErrors:       r.hadErrors.Load(),
		Counts:          r.metrics.Snapshot(),
	}
}

func (r *Runner) syncBreakerTrips() {
	cur := r.breaker.Trips()
	for {
		prev := r.syncedTrips.Load()
		if cur <= prev {
			return
		}
		if r.syncedTrips.CompareAndSwap(prev, cur) {
			for range cur - prev {
				r.metrics.IncBreakerTrip()
			}
			return
		}
	}
}

func (r *Runner) emitRecord(rec ProbeRecord) {
	rec.SchemaVersion = probeSchemaVersion
	rec.ObservedAt = r.nowFn().UTC()
	rec.Program = r.scrubber.ScrubText(r.cfg.Program.Name)
	rec.Proxy = r.client.ProxyInfo()

	if safeURL, err := r.scrubber.ScrubURL(rec.TargetURL); err == nil {
		rec.TargetURL = safeURL
	} else if rec.TargetURL != "" {
		rec.TargetURL = redact.RedactedValue
	}
	if rec.FinalURL != "" {
		if safeFinal, err := r.scrubber.ScrubURL(rec.FinalURL); err == nil {
			rec.FinalURL = safeFinal
		} else {
			rec.FinalURL = redact.RedactedValue
		}
	}
	rec.Title = r.scrubber.ScrubText(rec.Title)
	rec.WAF = r.scrubber.ScrubText(rec.WAF)
	rec.SecurityTxt = r.scrubber.ScrubText(rec.SecurityTxt)
	rec.FaviconHash = r.scrubber.ScrubText(rec.FaviconHash)
	if len(rec.Extra) > 0 {
		if cleaned, ok := r.scrubber.ScrubAny(rec.Extra).(map[string]any); ok {
			rec.Extra = cleaned
		} else {
			rec.Extra = nil
		}
	}
	if !events.IsValidErrorCode(rec.ErrorCode) {
		rec.ErrorCode = events.ErrCodeUnknown
	}

	if err := r.deps.Sink.Emit(rec); err != nil {
		r.metrics.IncEventsDropped()
		r.hadErrors.Store(true)
		return
	}
	r.metrics.IncEventsEmitted()
}

func (r *Runner) classifyErr(err error) (code string, retryable bool, blockedStatus string) {
	if r.deps.ClassifyError != nil {
		c, ret, blk := r.deps.ClassifyError(err)
		if c != "" {
			return c, ret, blk
		}
	}
	return events.ClassifyError(err), false, ""
}

func (r *Runner) parseTarget(raw string) (Target, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Target{}, errors.New("target kosong")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return Target{}, err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return Target{}, errors.New("skema target harus http atau https")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return Target{}, errors.New("host target kosong")
	}
	u.User = nil
	u.Fragment = ""
	u.RawFragment = ""
	return Target{Raw: raw, URL: u.String(), Host: host}, nil
}

func (r *Runner) runTarget(ctx context.Context, raw string) {
	defer r.metrics.IncTargetDone()

	tgt, err := r.parseTarget(raw)
	if err != nil {
		r.hadErrors.Store(true)
		r.emitRecord(ProbeRecord{ProbeStatus: "error", ErrorCode: events.ErrCodeInvalidURL})
		return
	}

	if allowed, _ := r.deps.Scope.Allow(tgt.URL); !allowed {
		r.metrics.IncBlockedScope()
		r.emitRecord(ProbeRecord{
			TargetURL:   tgt.URL,
			Host:        tgt.Host,
			ProbeStatus: "blocked_scope",
			ErrorCode:   events.ErrCodeBlockedScope,
		})
		return
	}

	if r.cfg.Robots.Respect {
		allowed, rErr := r.deps.Robots.Allowed(ctx, tgt.URL, r.ua)
		if rErr != nil {
			if events.IsCanceledError(rErr) || ctx.Err() != nil {
				return
			}
			r.metrics.IncBlockedRobots()
			r.hadErrors.Store(true)
			r.emitRecord(ProbeRecord{
				TargetURL:   tgt.URL,
				Host:        tgt.Host,
				ProbeStatus: "blocked_robots",
				ErrorCode:   events.ErrCodeRobotsError,
			})
			return
		}
		if !allowed {
			r.metrics.IncBlockedRobots()
			r.emitRecord(ProbeRecord{
				TargetURL:   tgt.URL,
				Host:        tgt.Host,
				ProbeStatus: "blocked_robots",
				ErrorCode:   events.ErrCodeBlockedRobots,
			})
			return
		}
	}

	var lastResp *transport.Response
	var lastErrCode string
	attempts := 0

	for attempt := 0; ; attempt++ {
		if ctx.Err() != nil {
			return
		}
		if err := r.breaker.Allow(); err != nil {
			code := events.ErrCodeBreakerOpen
			if errors.Is(err, ratelimit.ErrKillSwitchActive) {
				code = events.ErrCodeKillSwitch
			}
			r.hadErrors.Store(true)
			r.emitRecord(ProbeRecord{
				TargetURL:   tgt.URL,
				Host:        tgt.Host,
				ProbeStatus: "error",
				ErrorCode:   code,
				Attempts:    attempts,
			})
			return
		}

		if err := r.budget.Reserve(r.cfg.Program.Name); err != nil {
			r.breaker.RecordNeutral()
			r.budgetStop.Store(true)
			code := events.ErrCodeBudgetRun
			if errors.Is(err, ratelimit.ErrProgramBudgetExhausted) {
				code = events.ErrCodeBudgetProgram
			}
			r.emitRecord(ProbeRecord{
				TargetURL:   tgt.URL,
				Host:        tgt.Host,
				ProbeStatus: "skipped_budget",
				ErrorCode:   code,
				Attempts:    attempts,
			})
			return
		}

		release, err := r.limiter.Acquire(ctx, tgt.Host, r.cfg.Program.Name)
		if err != nil {
			r.budget.Refund(r.cfg.Program.Name)
			r.breaker.RecordNeutral()
			return
		}

		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, tgt.URL, nil)
		if reqErr != nil {
			release()
			r.budget.Refund(r.cfg.Program.Name)
			r.breaker.RecordNeutral()
			r.hadErrors.Store(true)
			r.emitRecord(ProbeRecord{
				TargetURL:   tgt.URL,
				Host:        tgt.Host,
				ProbeStatus: "error",
				ErrorCode:   events.ErrCodeInvalidURL,
				Attempts:    attempts,
			})
			return
		}

		attempts++
		resp, doErr := r.client.Do(req)
		release()
		r.metrics.IncRequest()

		if doErr != nil {
			if events.IsCanceledError(doErr) || ctx.Err() != nil {
				r.breaker.RecordNeutral()
				return
			}
			code, retryable, blockedStatus := r.classifyErr(doErr)
			lastErrCode = code

			if blockedStatus != "" {
				r.breaker.RecordNeutral()
				if blockedStatus == "blocked_scope" {
					r.metrics.IncBlockedScope()
				} else if blockedStatus == "blocked_netguard" {
					r.metrics.IncBlockedNet()
				}
				r.emitRecord(ProbeRecord{
					TargetURL:   tgt.URL,
					Host:        tgt.Host,
					ProbeStatus: blockedStatus,
					ErrorCode:   code,
					Attempts:    attempts,
				})
				return
			}

			if events.IsTimeoutError(doErr) {
				r.metrics.IncTimeout()
			} else {
				r.metrics.IncError()
			}
			r.breaker.RecordFailure()
			r.syncBreakerTrips()

			if retryable {
				cont, wErr := r.backoff.Wait(ctx, attempt, "")
				if wErr != nil {
					return
				}
				if cont {
					r.metrics.IncRetry()
					continue
				}
			}
			break
		}

		lastResp = resp
		lastErrCode = events.ErrCodeNone
		r.metrics.RecordHTTPStatus(resp.StatusCode)
		r.breaker.RecordStatus(resp.StatusCode)
		r.syncBreakerTrips()

		if ratelimit.ShouldRetryStatus(resp.StatusCode) {
			cont, wErr := r.backoff.Wait(ctx, attempt, resp.Headers.Get("Retry-After"))
			if wErr != nil {
				return
			}
			if cont {
				r.metrics.IncRetry()
				continue
			}
		}
		break
	}

	if lastResp == nil {
		r.hadErrors.Store(true)
		r.emitRecord(ProbeRecord{
			TargetURL:   tgt.URL,
			Host:        tgt.Host,
			ProbeStatus: "error",
			ErrorCode:   lastErrCode,
			Attempts:    attempts,
		})
		return
	}

	rec := ProbeRecord{
		TargetURL:     tgt.URL,
		FinalURL:      lastResp.FinalURL,
		Host:          tgt.Host,
		ProbeStatus:   "ok",
		StatusCode:    lastResp.StatusCode,
		Proto:         lastResp.Proto,
		ContentLength: lastResp.ContentLength,
		RawBytes:      lastResp.RawBytes,
		Truncated:     lastResp.Truncated,
		RedirectCount: lastResp.RedirectCount,
		DurationMS:    lastResp.Duration.Milliseconds(),
		Headers:       r.scrubber.ScrubHeaders(lastResp.Headers),
		TLS:           lastResp.TLS,
		Attempts:      attempts,
	}

	if r.deps.Extractor != nil {
		meta := r.deps.Extractor.Extract(tgt.URL, lastResp)
		rec.Title = meta.Title
		if r.cfg.Security.DetectWAF {
			rec.WAF = meta.WAF
			if strings.TrimSpace(meta.WAF) != "" {
				r.metrics.IncWAFChallenge()
			}
		}
		rec.FaviconHash = meta.FaviconHash
		rec.SecurityTxt = meta.SecurityTxt
		rec.Extra = meta.Extra
	}

	if r.cfg.Security.FetchSecurityTxt && r.deps.Extractor != nil {
		if body, ok := r.fetchAuxiliary(ctx, tgt.URL, "/.well-known/security.txt"); ok {
			rec.SecurityTxt = r.deps.Extractor.SummarizeSecurityTxt(body)
		}
	}
	if r.cfg.Security.FetchFavicon && r.deps.Extractor != nil && rec.FaviconHash == "" {
		if body, ok := r.fetchAuxiliary(ctx, tgt.URL, "/favicon.ico"); ok {
			rec.FaviconHash = r.deps.Extractor.HashFavicon(body)
		}
	}

	r.emitRecord(rec)
}

func (r *Runner) fetchAuxiliary(ctx context.Context, baseURL, path string) ([]byte, bool) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, false
	}
	aux := (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: path}).String()
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))

	if allowed, _ := r.deps.Scope.Allow(aux); !allowed {
		r.metrics.IncBlockedScope()
		return nil, false
	}
	if r.cfg.Robots.Respect {
		allowed, rErr := r.deps.Robots.Allowed(ctx, aux, r.ua)
		if rErr != nil || !allowed {
			r.metrics.IncBlockedRobots()
			return nil, false
		}
	}
	if err := r.breaker.Allow(); err != nil {
		return nil, false
	}
	if err := r.budget.Reserve(r.cfg.Program.Name); err != nil {
		r.breaker.RecordNeutral()
		r.budgetStop.Store(true)
		return nil, false
	}

	release, err := r.limiter.Acquire(ctx, host, r.cfg.Program.Name)
	if err != nil {
		r.budget.Refund(r.cfg.Program.Name)
		r.breaker.RecordNeutral()
		return nil, false
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, aux, nil)
	if err != nil {
		release()
		r.budget.Refund(r.cfg.Program.Name)
		r.breaker.RecordNeutral()
		return nil, false
	}

	resp, err := r.client.Do(req)
	release()
	r.metrics.IncRequest()
	if err != nil {
		if events.IsCanceledError(err) || ctx.Err() != nil {
			r.breaker.RecordNeutral()
			return nil, false
		}
		_, _, blockedStatus := r.classifyErr(err)
		if blockedStatus != "" {
			r.breaker.RecordNeutral()
			if blockedStatus == "blocked_scope" {
				r.metrics.IncBlockedScope()
			} else if blockedStatus == "blocked_netguard" {
				r.metrics.IncBlockedNet()
			}
			return nil, false
		}
		if events.IsTimeoutError(err) {
			r.metrics.IncTimeout()
		} else {
			r.metrics.IncError()
		}
		r.breaker.RecordFailure()
		r.syncBreakerTrips()
		return nil, false
	}

	r.metrics.RecordHTTPStatus(resp.StatusCode)
	r.breaker.RecordStatus(resp.StatusCode)
	r.syncBreakerTrips()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || len(resp.Body) == 0 {
		return nil, false
	}
	return resp.Body, true
}
