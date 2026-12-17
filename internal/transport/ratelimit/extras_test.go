package ratelimit

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"
)

func TestParseRetryAfter(t *testing.T) {
	base := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	if d, ok := ParseRetryAfter("12", base); !ok || d != 12*time.Second {
		t.Fatalf("detik bulat gagal: d=%v ok=%v", d, ok)
	}
	if d, ok := ParseRetryAfter("-5", base); !ok || d != 0 {
		t.Fatalf("detik negatif seharusnya di-clamp ke 0: d=%v ok=%v", d, ok)
	}
	if d, ok := ParseRetryAfter("9999999999999999", base); !ok || d != MaxInterval {
		t.Fatalf("detik overflow seharusnya di-clamp ke MaxInterval: d=%v ok=%v", d, ok)
	}
	httpDate := base.Add(9 * time.Second).UTC().Format(http.TimeFormat)
	if d, ok := ParseRetryAfter(httpDate, base); !ok || d != 9*time.Second {
		t.Fatalf("HTTP-date gagal: d=%v ok=%v", d, ok)
	}
	if _, ok := ParseRetryAfter("invalid-value", base); ok {
		t.Fatal("nilai tidak valid seharusnya mengembalikan ok=false")
	}
}

func TestBackoff_EqualJitterAndRetryAfter(t *testing.T) {
	bo := NewBackoff(BackoffConfig{
		MaxRetries:        3,
		BaseDelay:         100 * time.Millisecond,
		MaxDelay:          300 * time.Millisecond,
		RespectRetryAfter: true,
		MaxRetryAfter:     2 * time.Second,
	})
	bo.jitterFn = func(limit time.Duration) time.Duration { return limit / 2 }

	// attempt 0: exp=100ms -> half=50 + 25 = 75ms.
	if d, ok := bo.NextDelay(0, ""); !ok || d != 75*time.Millisecond {
		t.Fatalf("attempt 0 salah: d=%v ok=%v", d, ok)
	}
	// Retry-After 1s lebih besar dari backoff -> dipakai 1s.
	if d, ok := bo.NextDelay(0, "1"); !ok || d != time.Second {
		t.Fatalf("Retry-After seharusnya dihormati: d=%v ok=%v", d, ok)
	}
	// Retry-After melampaui MaxRetryAfter (2s) -> batalkan retry.
	if _, ok := bo.NextDelay(0, "10"); ok {
		t.Fatal("Retry-After > MaxRetryAfter seharusnya menolak retry")
	}
	// Attempt >= MaxRetries -> selesai.
	if _, ok := bo.NextDelay(3, ""); ok {
		t.Fatal("attempt melewati MaxRetries seharusnya mengembalikan ok=false")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if cont, err := bo.Wait(ctx, 0, ""); cont || !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait seharusnya berhenti saat ctx batal: cont=%v err=%v", cont, err)
	}
}

func TestBreaker_TransitionsAndKillSwitch(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	br := NewBreaker(BreakerConfig{
		ErrorThreshold:    2,
		Cooldown:          10 * time.Second,
		HalfOpenMaxProbes: 1,
	})
	br.nowFn = func() time.Time { return now }

	if err := br.Allow(); err != nil {
		t.Fatal(err)
	}
	br.RecordStatus(404) // 404 bukan badai overload.
	br.RecordStatus(429)
	if br.State() != BreakerClosed {
		t.Fatalf("1 error belum boleh membuka breaker: %v", br.State())
	}
	br.RecordStatus(503)
	if br.State() != BreakerOpen || br.Trips() != 1 {
		t.Fatalf("breaker seharusnya open (trips=1), dapat state=%v trips=%d", br.State(), br.Trips())
	}
	if err := br.Allow(); !errors.Is(err, ErrBreakerOpen) {
		t.Fatalf("saat cooldown harus ErrBreakerOpen, dapat %v", err)
	}

	// Lewati cooldown -> half-open hanya izinkan 1 probe.
	now = now.Add(11 * time.Second)
	if err := br.Allow(); err != nil {
		t.Fatalf("probe half-open pertama seharusnya diizinkan: %v", err)
	}
	if err := br.Allow(); !errors.Is(err, ErrBreakerOpen) {
		t.Fatalf("probe half-open kedua seharusnya tertahan: %v", err)
	}
	// Neutral melepas slot half-open tanpa menutup/membuka ulang.
	br.RecordNeutral()
	if err := br.Allow(); err != nil {
		t.Fatalf("probe seharusnya diizinkan lagi setelah RecordNeutral: %v", err)
	}
	// Gagal di half-open membuka kembali breaker.
	br.RecordFailure()
	if br.State() != BreakerOpen || br.Trips() != 2 {
		t.Fatalf("breaker gagal kembali ke open: state=%v trips=%d", br.State(), br.Trips())
	}

	// Sukses di half-open berikutnya menutup breaker.
	now = now.Add(11 * time.Second)
	if err := br.Allow(); err != nil {
		t.Fatal(err)
	}
	br.RecordSuccess()
	if br.State() != BreakerClosed {
		t.Fatalf("breaker seharusnya closed setelah probe sukses: %v", br.State())
	}

	br.Kill()
	if err := br.Allow(); !errors.Is(err, ErrKillSwitchActive) {
		t.Fatalf("kill-switch seharusnya mengembalikan ErrKillSwitchActive, dapat %v", err)
	}
}

func TestBudget_CapsRefundAndConcurrency(t *testing.T) {
	b := NewBudget(BudgetConfig{MaxPerProgram: 2, MaxGlobal: 3})
	if err := b.Reserve("Prog-A."); err != nil {
		t.Fatal(err)
	}
	if err := b.Reserve("prog-a"); err != nil {
		t.Fatal(err)
	}
	if err := b.Reserve("PROG-A"); !errors.Is(err, ErrProgramBudgetExhausted) {
		t.Fatalf("kuota program seharusnya habis, dapat %v", err)
	}
	b.Refund("prog-a")
	if err := b.Reserve("prog-a"); err != nil {
		t.Fatalf("Reserve setelah Refund seharusnya berhasil: %v", err)
	}
	if err := b.Reserve("prog-b"); err != nil {
		t.Fatal(err)
	}
	if err := b.Reserve("prog-c"); !errors.Is(err, ErrRunBudgetExhausted) {
		t.Fatalf("kuota global seharusnya habis, dapat %v", err)
	}

	// Uji konkurensi atomik.
	cb := NewBudget(BudgetConfig{MaxPerProgram: 50, MaxGlobal: 50})
	var wg sync.WaitGroup
	var mu sync.Mutex
	okCount := 0
	for range 80 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if cb.Reserve("race-prog") == nil {
				mu.Lock()
				okCount++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if okCount != 50 {
		t.Fatalf("konkurensi budget harus meloloskan tepat 50 slot, dapat %d", okCount)
	}
}
