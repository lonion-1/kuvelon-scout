package ratelimit

import (
	"context"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	defaultMaxRetries    = 2
	maxRetriesCap        = 5
	defaultBaseDelay     = 500 * time.Millisecond
	defaultMaxDelay      = 10 * time.Second
	defaultMaxRetryAfter = 30 * time.Second
)

// BackoffConfig mengatur retry sopan, jitter, dan batas hormat terhadap Retry-After.
type BackoffConfig struct {
	MaxRetries        int
	BaseDelay         time.Duration
	MaxDelay          time.Duration
	RespectRetryAfter bool
	MaxRetryAfter     time.Duration
}

// Backoff menghitung jeda retry eksponensial dengan equal jitter dan parsing Retry-After.
type Backoff struct {
	cfg      BackoffConfig
	nowFn    func() time.Time
	jitterFn func(limit time.Duration) time.Duration
}

// NewBackoff menormalisasi konfigurasi retry dengan batas pengaman.
func NewBackoff(cfg BackoffConfig) *Backoff {
	if cfg.MaxRetries < 0 {
		cfg.MaxRetries = 0
	}
	if cfg.MaxRetries == 0 {
		cfg.MaxRetries = defaultMaxRetries
	}
	if cfg.MaxRetries > maxRetriesCap {
		cfg.MaxRetries = maxRetriesCap
	}
	if cfg.BaseDelay <= 0 {
		cfg.BaseDelay = defaultBaseDelay
	}
	if cfg.MaxDelay < cfg.BaseDelay {
		cfg.MaxDelay = max(defaultMaxDelay, cfg.BaseDelay)
	}
	if cfg.MaxRetryAfter < 0 {
		cfg.MaxRetryAfter = 0
	}
	if cfg.RespectRetryAfter && cfg.MaxRetryAfter == 0 {
		cfg.MaxRetryAfter = defaultMaxRetryAfter
	}
	return &Backoff{
		cfg:   cfg,
		nowFn: time.Now,
		jitterFn: func(limit time.Duration) time.Duration {
			if limit <= 1 {
				return 0
			}
			return time.Duration(rand.Int64N(int64(limit)))
		},
	}
}

// ShouldRetryStatus membatasi retry hanya pada status overload/gateway sementara.
func ShouldRetryStatus(code int) bool {
	return code == http.StatusTooManyRequests ||
		code == http.StatusBadGateway ||
		code == http.StatusServiceUnavailable ||
		code == http.StatusGatewayTimeout
}

// ParseRetryAfter membaca header Retry-After dalam bentuk detik bulat atau HTTP-date.
func ParseRetryAfter(headerVal string, now time.Time) (time.Duration, bool) {
	s := strings.TrimSpace(headerVal)
	if s == "" {
		return 0, false
	}
	if secs, err := strconv.ParseInt(s, 10, 64); err == nil {
		if secs <= 0 {
			return 0, true
		}
		maxSecs := int64(MaxInterval / time.Second)
		if secs > maxSecs {
			return MaxInterval, true
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(s); err == nil {
		d := t.Sub(now)
		if d < 0 {
			return 0, true
		}
		if d > MaxInterval {
			return MaxInterval, true
		}
		return d, true
	}
	return 0, false
}

// NextDelay mengembalikan durasi tunggu untuk attempt (0-based retry index).
// Mengembalikan ok=false bila jatah retry habis atau Retry-After melebihi MaxRetryAfter.
func (b *Backoff) NextDelay(attempt int, retryAfterHeader string) (time.Duration, bool) {
	if attempt < 0 || attempt >= b.cfg.MaxRetries {
		return 0, false
	}

	exp := b.cfg.BaseDelay
	for i := 0; i < attempt; i++ {
		if exp >= b.cfg.MaxDelay/2 {
			exp = b.cfg.MaxDelay
			break
		}
		exp *= 2
	}
	if exp > b.cfg.MaxDelay {
		exp = b.cfg.MaxDelay
	}

	delay := exp
	if exp > 1 {
		half := exp / 2
		delay = half + b.jitterFn(exp-half)
	}

	if b.cfg.RespectRetryAfter && strings.TrimSpace(retryAfterHeader) != "" {
		if ra, ok := ParseRetryAfter(retryAfterHeader, b.nowFn()); ok {
			if ra > b.cfg.MaxRetryAfter {
				return 0, false
			}
			if ra > delay {
				delay = ra
			}
		}
	}
	return delay, true
}

// Wait tidur selama jeda retry berikutnya sambil tetap peka terhadap pembatalan ctx.
func (b *Backoff) Wait(ctx context.Context, attempt int, retryAfterHeader string) (bool, error) {
	d, ok := b.NextDelay(attempt, retryAfterHeader)
	if !ok {
		return false, nil
	}
	if err := sleepCtx(ctx, d); err != nil {
		return false, err
	}
	return true, nil
}
