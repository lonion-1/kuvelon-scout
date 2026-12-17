package ratelimit

import (
	"context"
	"errors"
	"math"
	"strings"
	"sync"
	"time"
)

const (
	// MaxHostRPS adalah batas keras per-host yang tidak boleh dinaikkan lewat TOML.
	MaxHostRPS = 1.0
	// MaxProgramRPS adalah plafon maksimum per-program bila diisi eksplisit di policy TOML.
	MaxProgramRPS = 10.0
	// MaxGlobalRPS adalah plafon maksimum global bila diisi eksplisit di policy TOML.
	MaxGlobalRPS = 10.0
	// MaxInterval mencegah overflow durasi saat nilai RPS terlalu kecil mendekati nol.
	MaxInterval = 24 * time.Hour
)

var (
	// ErrInvalidRPS dikembalikan saat nilai RPS berupa NaN, Inf, <= 0, atau terlalu kecil.
	ErrInvalidRPS = errors.New("invalid rps")
	// ErrHostCapExceeded dikembalikan saat rate per-host melebihi batas keras 1 rps.
	ErrHostCapExceeded = errors.New("per-host rps exceeds hard cap 1")
	// ErrPolicyCapExceeded dikembalikan saat rate per-program atau global melebihi plafon 10 rps.
	ErrPolicyCapExceeded = errors.New("program/global rps exceeds cap 10")
)

func normalizeKey(key string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(key)), ".")
}

func rpsToInterval(rps, maxRPS float64, capErr error) (time.Duration, error) {
	if math.IsNaN(rps) || math.IsInf(rps, 0) || rps <= 0 {
		return 0, ErrInvalidRPS
	}
	if rps > maxRPS {
		return 0, capErr
	}
	ns := float64(time.Second) / rps
	if math.IsNaN(ns) || math.IsInf(ns, 0) || ns <= 0 || ns > float64(MaxInterval) {
		return 0, ErrInvalidRPS
	}
	d := time.Duration(ns)
	if d <= 0 {
		d = 1
	}
	return d, nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}()
	select {
	case <-timer.C:
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Limiter menjaga jarak minimum antar request per key tanpa menghanguskan slot saat ctx batal.
type Limiter struct {
	mu        sync.Mutex
	last      map[string]time.Time
	interval  time.Duration
	evictAge  time.Duration
	lastSweep time.Time
	nowFn     func() time.Time
}

// New membuat Limiter per-host dengan batas keras <= 1 rps (mendukung nilai < 1, mis. 0.2 atau 0.5).
func New(rps float64) (*Limiter, error) {
	return newWithCap(rps, MaxHostRPS, ErrHostCapExceeded)
}

func newWithCap(rps, maxRPS float64, capErr error) (*Limiter, error) {
	interval, err := rpsToInterval(rps, maxRPS, capErr)
	if err != nil {
		return nil, err
	}
	evictAge := max(interval*2, time.Minute)
	return &Limiter{
		last:     make(map[string]time.Time),
		interval: interval,
		evictAge: evictAge,
		nowFn:    time.Now,
	}, nil
}

// Interval mengembalikan jarak minimum antar slot yang dihitung dari RPS.
func (l *Limiter) Interval() time.Duration {
	return l.interval
}

// Wait menahan pemanggil sampai slot untuk key siap atau ctx dibatalkan.
// Slot hanya dicatat saat benar-benar diberikan sehingga pembatalan ctx tidak membuang slot.
func (l *Limiter) Wait(ctx context.Context, key string) error {
	norm := normalizeKey(key)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		l.mu.Lock()
		now := l.nowFn()
		// Inisialisasi lastSweep secara lazy agar aman terhadap injeksi nowFn dan loncatan jam mundur.
		if l.lastSweep.IsZero() || now.Before(l.lastSweep) || now.Sub(l.lastSweep) >= l.evictAge {
			l.evictLocked(now)
		}

		prev, ok := l.last[norm]
		var waitDur time.Duration
		if ok {
			waitDur = prev.Add(l.interval).Sub(now)
		}
		if waitDur <= 0 {
			if err := ctx.Err(); err != nil {
				l.mu.Unlock()
				return err
			}
			l.last[norm] = now
			l.mu.Unlock()
			return nil
		}
		l.mu.Unlock()

		if err := sleepCtx(ctx, waitDur); err != nil {
			return err
		}
	}
}

// EvictStale menghapus key yang sudah melewati masa evictAge agar map tidak membengkak.
func (l *Limiter) EvictStale(now time.Time) {
	l.mu.Lock()
	l.evictLocked(now)
	l.mu.Unlock()
}

// Len mengembalikan jumlah key aktif di dalam map limiter.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.last)
}

func (l *Limiter) evictLocked(now time.Time) {
	for k, t := range l.last {
		if now.Sub(t) >= l.evictAge {
			delete(l.last, k)
		}
	}
	l.lastSweep = now
}
