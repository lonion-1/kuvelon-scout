package ratelimit

import (
	"context"
	"errors"
	"math"
	"sync/atomic"
	"testing"
	"time"
)

func TestNew_RejectsInvalidAndCaps(t *testing.T) {
	bad := []float64{0, -1, math.NaN(), math.Inf(1), math.Inf(-1), 1.01, 1e-9}
	for _, r := range bad {
		if _, err := New(r); err == nil {
			t.Errorf("New(%v) seharusnya mengembalikan error", r)
		}
	}

	// Nilai per-host < 1 rps wajib diizinkan.
	l, err := New(0.5)
	if err != nil {
		t.Fatalf("New(0.5) gagal: %v", err)
	}
	if l.Interval() != 2*time.Second {
		t.Fatalf("interval diharapkan 2s, dapat %v", l.Interval())
	}

	if _, err := NewThree(1.5, 1, 1); !errors.Is(err, ErrHostCapExceeded) {
		t.Fatalf("diharapkan ErrHostCapExceeded, dapat %v", err)
	}
	if _, err := NewThree(1, 10.1, 1); !errors.Is(err, ErrPolicyCapExceeded) {
		t.Fatalf("diharapkan ErrPolicyCapExceeded (program), dapat %v", err)
	}
	if _, err := NewThree(1, 1, math.NaN()); !errors.Is(err, ErrInvalidRPS) {
		t.Fatalf("diharapkan ErrInvalidRPS (NaN global), dapat %v", err)
	}
	if _, err := NewHostConcurrency(2); err == nil {
		t.Fatal("concurrency != 1 seharusnya ditolak")
	}
}

func TestLimiter_CancelDoesNotBurnSlot(t *testing.T) {
	l, err := New(1)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Wait(context.Background(), "a.example"); err != nil {
		t.Fatal(err)
	}

	t0 := time.Now()
	ctxCancel, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	if err := l.Wait(ctxCancel, "a.example"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("diharapkan DeadlineExceeded, dapat %v", err)
	}

	// Slot berikutnya tetap siap ~1s setelah call pertama, bukan ~2s.
	if err := l.Wait(context.Background(), "a.example"); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(t0)
	if elapsed > 1400*time.Millisecond {
		t.Fatalf("slot ikut hangus saat ctx dibatalkan; elapsed=%v", elapsed)
	}
}

func TestThree_AntiBurstOnSharedProgramAndGlobal(t *testing.T) {
	th, err := NewThree(1, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	// Request host lain lebih dulu memakan slot program/global.
	if err := th.Wait(context.Background(), "b.example", "prog1"); err != nil {
		t.Fatal(err)
	}
	if err := th.Wait(context.Background(), "a.example", "prog1"); err != nil {
		t.Fatal(err)
	}
	tA1 := time.Now()

	// Ganggu program/global agar request a.example berikutnya menunggu lebih lama.
	if err := th.Wait(context.Background(), "c.example", "prog1"); err != nil {
		t.Fatal(err)
	}
	if err := th.Wait(context.Background(), "a.example", "prog1"); err != nil {
		t.Fatal(err)
	}
	tA2 := time.Now()

	gap := tA2.Sub(tA1)
	if gap < 950*time.Millisecond {
		t.Fatalf("terjadi burst pada host sama: gap=%v (< 950ms)", gap)
	}
}

func TestHostConcurrency_EnforcesOneAndCleansUp(t *testing.T) {
	hc, err := NewHostConcurrency(1)
	if err != nil {
		t.Fatal(err)
	}
	rel1, err := hc.Acquire(context.Background(), "a.example")
	if err != nil {
		t.Fatal(err)
	}

	// Waiter yang dibatalkan tidak boleh macet atau bocor slot.
	ctxShort, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := hc.Acquire(ctxShort, "A.EXAMPLE."); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("diharapkan DeadlineExceeded, dapat %v", err)
	}

	var acquired atomic.Bool
	done := make(chan struct{})
	go func() {
		rel2, err := hc.Acquire(context.Background(), "a.example")
		if err != nil {
			t.Errorf("goroutine kedua gagal acquire: %v", err)
			close(done)
			return
		}
		acquired.Store(true)
		rel2()
		rel2() // double release wajib aman
		close(done)
	}()

	time.Sleep(50 * time.Millisecond)
	if acquired.Load() {
		t.Fatal("host kedua lolos saat request pertama masih berjalan")
	}

	rel1()
	<-done
	if !acquired.Load() {
		t.Fatal("goroutine kedua tidak berhasil acquire setelah release")
	}
	if hc.ActiveHosts() != 0 {
		t.Fatalf("map slot tidak bersih, sisa=%d", hc.ActiveHosts())
	}
}

func TestLimiter_EvictStale(t *testing.T) {
	l, err := New(1)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	l.nowFn = func() time.Time { return base }

	if err := l.Wait(context.Background(), "old.example"); err != nil {
		t.Fatal(err)
	}
	l.nowFn = func() time.Time { return base.Add(2 * time.Minute) }
	if err := l.Wait(context.Background(), "new.example"); err != nil {
		t.Fatal(err)
	}
	// Evict otomatis saat Wait baru berjalan harus menyisakan new.example saja.
	if l.Len() != 1 {
		t.Fatalf("diharapkan 1 key aktif setelah eviction, dapat %d", l.Len())
	}
}
