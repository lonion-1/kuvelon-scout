package ratelimit

import (
	"errors"
	"os"
	"sync"
	"time"
)

// BreakerState merepresentasikan status circuit breaker.
type BreakerState int

const (
	BreakerClosed BreakerState = iota
	BreakerOpen
	BreakerHalfOpen
)

// String mengubah status circuit breaker menjadi label ringkas untuk log/health.
func (s BreakerState) String() string {
	switch s {
	case BreakerClosed:
		return "closed"
	case BreakerOpen:
		return "open"
	case BreakerHalfOpen:
		return "half-open"
	default:
		return "unknown"
	}
}

var (
	// ErrBreakerOpen dikembalikan saat breaker terbuka akibat badai 429/5xx.
	ErrBreakerOpen = errors.New("circuit breaker terbuka")
	// ErrKillSwitchActive dikembalikan saat kill-switch file atau manual diaktifkan.
	ErrKillSwitchActive = errors.New("kill-switch aktif")
)

// BreakerConfig menampung ambang pembukaan circuit breaker dan path kill-switch opsional.
type BreakerConfig struct {
	ErrorThreshold    int
	Cooldown          time.Duration
	HalfOpenMaxProbes int
	KillSwitchFile    string
}

// Breaker menahan probing saat target mengirim badai 429/5xx atau kill-switch aktif.
type Breaker struct {
	mu                sync.Mutex
	state             BreakerState
	consecutiveErrs   int
	threshold         int
	cooldown          time.Duration
	halfOpenMaxProbes int
	halfOpenInFlight  int
	openedAt          time.Time
	trips             int64
	killed            bool
	killSwitchFn      func() bool
	nowFn             func() time.Time
}

// NewBreaker membuat circuit breaker dengan nilai bawaan aman bila parameter nol.
func NewBreaker(cfg BreakerConfig) *Breaker {
	threshold := cfg.ErrorThreshold
	if threshold < 1 {
		threshold = 5
	}
	cooldown := cfg.Cooldown
	if cooldown <= 0 {
		cooldown = 30 * time.Second
	}
	maxProbes := cfg.HalfOpenMaxProbes
	if maxProbes < 1 {
		maxProbes = 1
	}

	var killFn func() bool
	if cfg.KillSwitchFile != "" {
		path := cfg.KillSwitchFile
		killFn = func() bool {
			_, err := os.Stat(path)
			return err == nil
		}
	}

	return &Breaker{
		state:             BreakerClosed,
		threshold:         threshold,
		cooldown:          cooldown,
		halfOpenMaxProbes: maxProbes,
		killSwitchFn:      killFn,
		nowFn:             time.Now,
	}
}

// Allow memeriksa kill-switch dan status breaker sebelum request dikirim.
func (b *Breaker) Allow() error {
	// Periksa kill-switch file di luar mutex agar I/O tidak menghambat goroutine lain.
	if b.killSwitchFn != nil && b.killSwitchFn() {
		b.Kill()
		return ErrKillSwitchActive
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.killed {
		return ErrKillSwitchActive
	}

	now := b.nowFn()
	switch b.state {
	case BreakerClosed:
		return nil
	case BreakerOpen:
		if now.Before(b.openedAt.Add(b.cooldown)) {
			return ErrBreakerOpen
		}
		b.state = BreakerHalfOpen
		b.halfOpenInFlight = 1
		return nil
	case BreakerHalfOpen:
		if b.halfOpenInFlight >= b.halfOpenMaxProbes {
			return ErrBreakerOpen
		}
		b.halfOpenInFlight++
		return nil
	default:
		return ErrBreakerOpen
	}
}

// RecordSuccess mereset error beruntun dan menutup kembali breaker saat uji half-open sukses.
func (b *Breaker) RecordSuccess() {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.consecutiveErrs = 0
	if b.state == BreakerHalfOpen {
		b.halfOpenInFlight = 0
		b.state = BreakerClosed
	}
}

// RecordFailure mencatat kegagalan 429/5xx dan membuka breaker bila ambang tercapai.
func (b *Breaker) RecordFailure() {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.nowFn()
	switch b.state {
	case BreakerClosed:
		b.consecutiveErrs++
		if b.consecutiveErrs >= b.threshold {
			b.state = BreakerOpen
			b.openedAt = now
			b.trips++
		}
	case BreakerHalfOpen:
		b.halfOpenInFlight = 0
		b.state = BreakerOpen
		b.openedAt = now
		b.consecutiveErrs = b.threshold
		b.trips++
	case BreakerOpen:
		// Jangan perpanjang cooldown dari error sisa request lama agar jadwal uji half-open deterministik.
	}
}

// RecordNeutral melepaskan slot probe half-open saat request dibatalkan sebelum menyentuh jaringan.
func (b *Breaker) RecordNeutral() {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.state == BreakerHalfOpen && b.halfOpenInFlight > 0 {
		b.halfOpenInFlight--
	}
}

// RecordStatus memetakan status HTTP: 429/5xx dihitung gagal, 2xx-4xx lain dihitung sehat.
func (b *Breaker) RecordStatus(code int) {
	if code == 429 || (code >= 500 && code <= 599) {
		b.RecordFailure()
		return
	}
	if code >= 200 && code < 500 {
		b.RecordSuccess()
	}
}

// Kill mengaktifkan kill-switch secara permanen selama masa hidup run ini.
func (b *Breaker) Kill() {
	b.mu.Lock()
	b.killed = true
	b.mu.Unlock()
}

// State mengembalikan status breaker saat ini.
func (b *Breaker) State() BreakerState {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state
}

// Trips mengembalikan total jumlah pembukaan breaker selama run.
func (b *Breaker) Trips() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.trips
}

// IsKilled mengembalikan true bila kill-switch telah aktif.
func (b *Breaker) IsKilled() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.killed
}
