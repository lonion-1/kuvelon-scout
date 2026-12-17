package ratelimit

import (
	"context"
	"sync"
	"time"
)

// Three menerapkan pembatasan 3 lapis terkoordinasi (host, program, global) beserta
// semaphore concurrency=1 per host agar antrean program/global tidak memicu burst per-host.
type Three struct {
	mu           sync.Mutex
	hostLast     map[string]time.Time
	progLast     map[string]time.Time
	globLast     time.Time
	hostInterval time.Duration
	progInterval time.Duration
	globInterval time.Duration
	conc         *HostConcurrency
	evictAge     time.Duration
	lastSweep    time.Time
	nowFn        func() time.Time
}

// NewThree memvalidasi batas RPS 3 lapis: host <= 1, program <= 10, global <= 10.
func NewThree(hostRPS, programRPS, globalRPS float64) (*Three, error) {
	hostInt, err := rpsToInterval(hostRPS, MaxHostRPS, ErrHostCapExceeded)
	if err != nil {
		return nil, err
	}
	progInt, err := rpsToInterval(programRPS, MaxProgramRPS, ErrPolicyCapExceeded)
	if err != nil {
		return nil, err
	}
	globInt, err := rpsToInterval(globalRPS, MaxGlobalRPS, ErrPolicyCapExceeded)
	if err != nil {
		return nil, err
	}
	conc, err := NewHostConcurrency(1)
	if err != nil {
		return nil, err
	}
	maxInt := max(hostInt, max(progInt, globInt))
	return &Three{
		hostLast:     make(map[string]time.Time),
		progLast:     make(map[string]time.Time),
		hostInterval: hostInt,
		progInterval: progInt,
		globInterval: globInt,
		conc:         conc,
		evictAge:     max(maxInt*2, time.Minute),
		nowFn:        time.Now,
	}, nil
}

// Acquire memegang concurrency=1 per host lalu menunggu slot 3 lapis secara atomik.
// Pemanggil wajib memanggil release setelah respons HTTP selesai dibaca/ditutup.
func (t *Three) Acquire(ctx context.Context, host, program string) (func(), error) {
	release, err := t.conc.Acquire(ctx, host)
	if err != nil {
		return nil, err
	}
	if err := t.Wait(ctx, host, program); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

// Wait memeriksa dan memperbarui ketiga lapis (host, program, global) dalam satu lock
// ketika seluruh jeda telah terpenuhi, sehingga tidak pernah memicu burst atau membuang slot.
func (t *Three) Wait(ctx context.Context, host, program string) error {
	hKey := normalizeKey(host)
	pKey := normalizeKey(program)

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		t.mu.Lock()
		now := t.nowFn()
		// Inisialisasi lastSweep secara lazy agar aman terhadap injeksi nowFn dan loncatan jam mundur.
		if t.lastSweep.IsZero() || now.Before(t.lastSweep) || now.Sub(t.lastSweep) >= t.evictAge {
			t.evictLocked(now)
		}

		var waitDur time.Duration
		if prev, ok := t.hostLast[hKey]; ok {
			waitDur = max(waitDur, prev.Add(t.hostInterval).Sub(now))
		}
		if prev, ok := t.progLast[pKey]; ok {
			waitDur = max(waitDur, prev.Add(t.progInterval).Sub(now))
		}
		if !t.globLast.IsZero() {
			waitDur = max(waitDur, t.globLast.Add(t.globInterval).Sub(now))
		}

		if waitDur <= 0 {
			if err := ctx.Err(); err != nil {
				t.mu.Unlock()
				return err
			}
			// Pembaruan atomik dilakukan tepat saat slot benar-benar diberikan.
			t.hostLast[hKey] = now
			t.progLast[pKey] = now
			t.globLast = now
			t.mu.Unlock()
			return nil
		}
		t.mu.Unlock()

		if err := sleepCtx(ctx, waitDur); err != nil {
			return err
		}
	}
}

// EvictStale membersihkan timestamp host/program lama agar pemakaian memori tetap stabil.
func (t *Three) EvictStale(now time.Time) {
	t.mu.Lock()
	t.evictLocked(now)
	t.mu.Unlock()
}

// HostCount mengembalikan jumlah host yang tercatat di cache timestamp.
func (t *Three) HostCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.hostLast)
}

// ProgramCount mengembalikan jumlah program yang tercatat di cache timestamp.
func (t *Three) ProgramCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.progLast)
}

func (t *Three) evictLocked(now time.Time) {
	for k, ts := range t.hostLast {
		if now.Sub(ts) >= t.evictAge {
			delete(t.hostLast, k)
		}
	}
	for k, ts := range t.progLast {
		if now.Sub(ts) >= t.evictAge {
			delete(t.progLast, k)
		}
	}
	t.lastSweep = now
}
