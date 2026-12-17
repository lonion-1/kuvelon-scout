package ratelimit

import (
	"context"
	"testing"
	"time"
)

func TestThree_EvictStaleAndClockReset(t *testing.T) {
	th, err := NewThree(1, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	th.nowFn = func() time.Time { return base }

	if err := th.Wait(context.Background(), "old.example", "prog-old"); err != nil {
		t.Fatal(err)
	}
	if th.HostCount() != 1 || th.ProgramCount() != 1 {
		t.Fatalf("diharapkan 1 host & 1 program, dapat host=%d prog=%d", th.HostCount(), th.ProgramCount())
	}

	// Majukan waktu melewati evictAge (1 menit untuk 1 rps) agar sweep otomatis aktif.
	th.nowFn = func() time.Time { return base.Add(2 * time.Minute) }
	if err := th.Wait(context.Background(), "new.example", "prog-new"); err != nil {
		t.Fatal(err)
	}
	if th.HostCount() != 1 || th.ProgramCount() != 1 {
		t.Fatalf("diharapkan 1 host & 1 program setelah eviction, dapat host=%d prog=%d", th.HostCount(), th.ProgramCount())
	}

	// Simulasikan lastSweep lebih maju dari nowFn (seperti kasus clock jump mundur).
	// lastSweep harus direset tanpa menghapus entri yang baru 2 detik.
	th.lastSweep = base.Add(10 * time.Minute)
	th.nowFn = func() time.Time { return base.Add(2*time.Minute + 2*time.Second) }
	if err := th.Wait(context.Background(), "other.example", "prog-other"); err != nil {
		t.Fatal(err)
	}
	if th.HostCount() != 2 || th.ProgramCount() != 2 {
		t.Fatalf("entri baru tidak boleh terhapus saat lastSweep direset, dapat host=%d prog=%d", th.HostCount(), th.ProgramCount())
	}

	// Setelah lastSweep ter-reset, kemajuan waktu berikutnya wajib kembali memicu eviction.
	th.nowFn = func() time.Time { return base.Add(4 * time.Minute) }
	if err := th.Wait(context.Background(), "final.example", "prog-final"); err != nil {
		t.Fatal(err)
	}
	if th.HostCount() != 1 || th.ProgramCount() != 1 {
		t.Fatalf("eviction gagal aktif ulang setelah reset lastSweep, dapat host=%d prog=%d", th.HostCount(), th.ProgramCount())
	}
}
