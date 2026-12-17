package ratelimit

import (
	"context"
	"sync"
	"time"
)

type Limiter struct {
	mu       sync.Mutex
	next     map[string]time.Time
	interval time.Duration
}

func New(rps float64) *Limiter {
	if rps > 1 {
		rps = 1
	}
	if rps <= 0 {
		rps = 1
	}
	return &Limiter{next: map[string]time.Time{}, interval: time.Duration(float64(time.Second) / rps)}
}
func (l *Limiter) Wait(ctx context.Context, key string) error {
	l.mu.Lock()
	now := time.Now()
	t := l.next[key]
	if t.Before(now) {
		t = now
	}
	l.next[key] = t.Add(l.interval)
	l.mu.Unlock()
	d := time.Until(t)
	if d <= 0 {
		return nil
	}
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type Three struct{ Host, Program, Global *Limiter }

func NewThree(programRPS, globalRPS float64) *Three {
	// per-host hard cap 1; program/global plafon 10 only if explicit policy passes >0
	cap10 := func(r float64) *Limiter {
		if r <= 0 || r > 10 {
			r = 1
		}
		l := New(1)
		l.interval = time.Duration(float64(time.Second) / r)
		return l
	}
	return &Three{New(1), cap10(programRPS), cap10(globalRPS)}
}
func (t *Three) Wait(ctx context.Context, host, program string) error {
	if err := t.Host.Wait(ctx, host); err != nil {
		return err
	}
	if err := t.Program.Wait(ctx, program); err != nil {
		return err
	}
	return t.Global.Wait(ctx, "global")
}
