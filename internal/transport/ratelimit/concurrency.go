package ratelimit

import (
	"context"
	"errors"
	"sync"
)

type hostSlot struct {
	ch      chan struct{}
	waiters int
}

// HostConcurrency menjaga batas request aktif serentak per host selama request berlangsung.
type HostConcurrency struct {
	mu    sync.Mutex
	slots map[string]*hostSlot
	limit int
}

// NewHostConcurrency hanya mengizinkan concurrency=1 sesuai invariant per-host kuvelon-scout.
func NewHostConcurrency(limit int) (*HostConcurrency, error) {
	if limit != 1 {
		return nil, errors.New("per-host concurrency harus tepat 1")
	}
	return &HostConcurrency{
		slots: make(map[string]*hostSlot),
		limit: limit,
	}, nil
}

// Acquire mengambil slot eksklusif untuk host dan mengembalikan fungsi release yang aman dipanggil berulang.
func (h *HostConcurrency) Acquire(ctx context.Context, host string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	key := normalizeKey(host)

	h.mu.Lock()
	s, ok := h.slots[key]
	if !ok {
		s = &hostSlot{ch: make(chan struct{}, h.limit)}
		h.slots[key] = s
	}
	s.waiters++
	h.mu.Unlock()

	select {
	case s.ch <- struct{}{}:
		var once sync.Once
		release := func() {
			once.Do(func() {
				h.mu.Lock()
				<-s.ch
				s.waiters--
				if s.waiters == 0 {
					delete(h.slots, key)
				}
				h.mu.Unlock()
			})
		}
		if err := ctx.Err(); err != nil {
			release()
			return nil, err
		}
		return release, nil
	case <-ctx.Done():
		h.mu.Lock()
		s.waiters--
		if s.waiters == 0 {
			delete(h.slots, key)
		}
		h.mu.Unlock()
		return nil, ctx.Err()
	}
}

// ActiveHosts mengembalikan jumlah host yang sedang memegang atau mengantre slot.
func (h *HostConcurrency) ActiveHosts() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.slots)
}
