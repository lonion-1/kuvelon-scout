package health

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMetrics_ConcurrentSafety(t *testing.T) {
	m := NewMetrics()
	const workers = 16
	const loops = 50

	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for range loops {
				m.IncRequest()
				m.RecordHTTPStatus(200)
				m.RecordHTTPStatus(429)
				m.RecordHTTPStatus(404)
				m.RecordHTTPStatus(503)
				m.IncBlockedScope()
				m.IncBlockedNet()
				m.IncBlockedRobots()
				m.IncWAFChallenge()
				m.IncEventsEmitted()
			}
		}()
	}
	wg.Wait()

	want := int64(workers * loops)
	got := m.Snapshot()
	if got.RequestsTotal != want ||
		got.RequestsOK != want ||
		got.Requests429 != want ||
		got.RequestsClientErr != want ||
		got.Requests5xx != want ||
		got.BlockedScope != want ||
		got.BlockedNetguard != want ||
		got.BlockedRobots != want ||
		got.WAFChallenges != want ||
		got.EventsEmitted != want {
		t.Fatalf("counter konkurensi tidak akurat (diharapkan %d): %+v", want, got)
	}
}

func TestBuildManifest_StatusAndErrorSanitization(t *testing.T) {
	t0 := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	t1 := t0.Add(1500 * time.Millisecond)

	okMan := BuildManifest(ManifestInput{
		RunID: "run-1", Tool: "kuvelon-scout", ToolVersion: "0.1.0",
		StartedAt: t0, FinishedAt: t1,
		Counts: Counts{RequestsTotal: 1, RequestsOK: 1},
	})
	if okMan.Status != StatusOK || okMan.DurationMS != 1500 {
		t.Fatalf("manifest OK salah: %+v", okMan)
	}

	degMan := BuildManifest(ManifestInput{
		RunID: "run-2", Tool: "kuvelon-scout", StartedAt: t0, FinishedAt: t1,
		Counts: Counts{Requests429: 1},
	})
	if degMan.Status != StatusDegraded {
		t.Fatalf("seharusnya degraded saat ada 429, dapat %s", degMan.Status)
	}

	failMan := BuildManifest(ManifestInput{
		RunID: "run-3", Tool: "kuvelon-scout", StartedAt: t1, FinishedAt: t0,
		ExitCode: 2, ErrorCode: "dial https://secret-target.internal failed",
	})
	if failMan.Status != StatusFailed || failMan.DurationMS != 0 {
		t.Fatalf("manifest failed / clamp durasi salah: %+v", failMan)
	}
	if failMan.ErrorCode != "unknown_error" {
		t.Fatalf("pesan error mentah tidak boleh bocor ke manifest: %q", failMan.ErrorCode)
	}

	abortMan := BuildManifest(ManifestInput{
		RunID: "run-4", Tool: "kuvelon-scout", StartedAt: t0, FinishedAt: t1,
		Killed: true, ErrorCode: "breaker_open",
	})
	if abortMan.Status != StatusAborted || abortMan.ErrorCode != "breaker_open" {
		t.Fatalf("manifest aborted salah: %+v", abortMan)
	}
}

func TestManifest_WriteAtomicAndValidate(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "health-manifest.json")

	m := BuildManifest(ManifestInput{
		RunID: "run-atomic", Tool: "kuvelon-scout", ToolVersion: "0.1.0",
		StartedAt:  time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC),
		FinishedAt: time.Date(2026, 12, 17, 15, 0, 5, 0, time.UTC),
		Counts:     Counts{TargetsTotal: 2, TargetsDone: 2, RequestsTotal: 2, RequestsOK: 2, EventsEmitted: 2},
	})
	if err := WriteAtomic(outPath, m); err != nil {
		t.Fatalf("WriteAtomic gagal: %v", err)
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(raw), "\n") {
		t.Fatal("manifest wajib diakhiri newline")
	}

	var decoded Manifest
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("JSON manifest tidak valid: %v", err)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatalf("Validate manifest hasil baca gagal: %v", err)
	}

	// Pastikan tidak ada file temp tersisa.
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("diharapkan hanya 1 file akhir di dir, dapat %d (err=%v)", len(entries), err)
	}

	bad := m
	bad.ErrorCode = "https://target.internal"
	if err := bad.Validate(); err == nil {
		t.Fatal("error_code di luar allowlist seharusnya ditolak Validate()")
	}
	badNeg := m
	badNeg.Counts.RequestsOK = -1
	if err := badNeg.Validate(); err == nil {
		t.Fatal("counter negatif seharusnya ditolak Validate()")
	}
}
