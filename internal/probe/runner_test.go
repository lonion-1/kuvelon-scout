package probe

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/lonion-1/kuvelon-scout/internal/config"
	"github.com/lonion-1/kuvelon-scout/internal/guard/redact"
	"github.com/lonion-1/kuvelon-scout/internal/transport"
)

type fakeScope struct{ blockSubstr string }

func (f fakeScope) Allow(rawURL string) (bool, string) {
	if f.blockSubstr != "" && strings.Contains(rawURL, f.blockSubstr) {
		return false, "out_of_scope"
	}
	return true, ""
}

type fakeRobots struct{ blockSubstr string }

func (f fakeRobots) Allowed(ctx context.Context, rawURL, ua string) (bool, error) {
	if f.blockSubstr != "" && strings.Contains(rawURL, f.blockSubstr) {
		return false, nil
	}
	return true, nil
}

type fakeExtractor struct{}

func (fakeExtractor) Extract(rawURL string, resp *transport.Response) ExtractedMeta {
	return ExtractedMeta{
		Title: "Portal " + "password=secretvalue99",
		WAF:   resp.Headers.Get("X-Waf"),
	}
}
func (fakeExtractor) SummarizeSecurityTxt(body []byte) string {
	return strings.TrimSpace(string(body))
}
func (fakeExtractor) HashFavicon(body []byte) string {
	if len(body) > 0 {
		return "fav-123"
	}
	return ""
}

type sliceSink struct {
	mu   sync.Mutex
	recs []ProbeRecord
}

func (s *sliceSink) Emit(rec ProbeRecord) error {
	s.mu.Lock()
	s.recs = append(s.recs, rec)
	s.mu.Unlock()
	return nil
}

func testConfig() config.RuntimeConfig {
	cfg := config.DefaultRuntimeConfig()
	cfg.Program.Name = "runner-test"
	cfg.Rate.HostRPS = 1.0
	cfg.Rate.ProgramRPS = 10.0
	cfg.Rate.GlobalRPS = 10.0
	cfg.Retry.MaxRetries = 1
	cfg.Retry.BaseDelayMS = 50
	cfg.Retry.MaxDelayMS = 100
	cfg.Breaker.ErrorThreshold = 2
	return cfg
}

func TestNewRunner_FailClosed(t *testing.T) {
	cfg := testConfig()
	sink := &sliceSink{}

	if _, err := NewRunner(cfg, RunDeps{Sink: sink, DialContext: (&net.Dialer{}).DialContext}); err == nil {
		t.Fatal("Scope nil seharusnya ditolak")
	}
	if _, err := NewRunner(cfg, RunDeps{Scope: fakeScope{}, Sink: sink, DialContext: (&net.Dialer{}).DialContext}); err == nil {
		t.Fatal("Robots nil saat respect=true seharusnya ditolak")
	}
	if _, err := NewRunner(cfg, RunDeps{Scope: fakeScope{}, Robots: fakeRobots{}, Sink: sink}); err == nil {
		t.Fatal("DialContext nil tanpa proxy seharusnya ditolak")
	}
}

func TestRunner_HappyPathBlocksAndRedaction(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "test-srv")
		w.Header().Set("X-Waf", "cf-demo")
		w.Header().Set("Set-Cookie", "sid=jangan-bocor")
		_, _ = w.Write([]byte("hello"))
	})
	mux.HandleFunc("/.well-known/security.txt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("Contact: security@example.org"))
	})
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte{0x00, 0x00, 0x01, 0x00})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := testConfig()
	sink := &sliceSink{}
	r, err := NewRunner(cfg, RunDeps{
		Scope:       fakeScope{blockSubstr: "/oos"},
		Robots:      fakeRobots{blockSubstr: "/disallow"},
		Extractor:   fakeExtractor{},
		Sink:        sink,
		DialContext: (&net.Dialer{}).DialContext,
	})
	if err != nil {
		t.Fatal(err)
	}

	sum := r.Run(context.Background(), []string{
		srv.URL + "/ok?access_token=rahasia&lang=id",
		srv.URL + "/oos",
		srv.URL + "/disallow",
	})
	if sum.Counts.BlockedScope != 1 || sum.Counts.BlockedRobots != 1 || sum.Counts.EventsEmitted != 3 {
		t.Fatalf("counter tidak sesuai: %+v", sum.Counts)
	}
	if sum.Counts.WAFChallenges != 1 {
		t.Fatalf("WAF challenge seharusnya tercatat 1: %+v", sum.Counts)
	}

	var okRec *ProbeRecord
	for i := range sink.recs {
		if sink.recs[i].ProbeStatus == "ok" {
			okRec = &sink.recs[i]
		}
	}
	if okRec == nil {
		t.Fatal("record ok tidak ditemukan")
	}
	if strings.Contains(okRec.TargetURL, "rahasia") || strings.Contains(okRec.Title, "secretvalue99") {
		t.Fatalf("data sensitif bocor: url=%q title=%q", okRec.TargetURL, okRec.Title)
	}
	if _, hasCookie := okRec.Headers["set-cookie"]; hasCookie {
		t.Fatalf("header set-cookie seharusnya tersaring allowlist: %+v", okRec.Headers)
	}
	if okRec.SecurityTxt != "Contact: security@example.org" || okRec.FaviconHash != "fav-123" {
		t.Fatalf("aux probe gagal: sec=%q fav=%q", okRec.SecurityTxt, okRec.FaviconHash)
	}
	if !strings.Contains(okRec.Title, redact.RedactedValue) {
		t.Fatalf("title seharusnya mengandung penanda redaksi: %q", okRec.Title)
	}
}

func TestRunner_RetryOn429AndBudgetCap(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte("recovered"))
	}))
	defer srv.Close()

	cfg := testConfig()
	cfg.Security.FetchSecurityTxt = false
	cfg.Security.FetchFavicon = false
	sink := &sliceSink{}
	r, err := NewRunner(cfg, RunDeps{
		Scope:       fakeScope{},
		Robots:      fakeRobots{},
		Sink:        sink,
		DialContext: (&net.Dialer{}).DialContext,
	})
	if err != nil {
		t.Fatal(err)
	}

	sum := r.Run(context.Background(), []string{srv.URL + "/flaky"})
	if sum.Counts.Requests429 != 1 || sum.Counts.RequestsOK != 1 || sum.Counts.RetriesTotal != 1 {
		t.Fatalf("counter retry 429 tidak sesuai: %+v", sum.Counts)
	}

	// Uji budget cap keras (MaxRequestsRun = 1).
	cfgB := testConfig()
	cfgB.Rate.MaxRequestsRun = 1
	cfgB.Retry.MaxRetries = 0
	cfgB.Security.FetchSecurityTxt = false
	cfgB.Security.FetchFavicon = false
	sinkB := &sliceSink{}
	rb, err := NewRunner(cfgB, RunDeps{
		Scope:       fakeScope{},
		Robots:      fakeRobots{},
		Sink:        sinkB,
		DialContext: (&net.Dialer{}).DialContext,
	})
	if err != nil {
		t.Fatal(err)
	}
	sumB := rb.Run(context.Background(), []string{srv.URL + "/a", srv.URL + "/b"})
	if !sumB.BudgetExhausted || sumB.Counts.RequestsTotal != 1 {
		t.Fatalf("budget cap seharusnya menghentikan run di 1 request: sum=%+v", sumB)
	}
}

func TestRunner_BreakerTripsOn503(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	cfg := testConfig()
	cfg.Retry.MaxRetries = 0
	cfg.Breaker.ErrorThreshold = 2
	cfg.Security.FetchSecurityTxt = false
	cfg.Security.FetchFavicon = false
	sink := &sliceSink{}

	r, err := NewRunner(cfg, RunDeps{
		Scope:       fakeScope{},
		Robots:      fakeRobots{},
		Sink:        sink,
		DialContext: (&net.Dialer{}).DialContext,
		Workers:     1,
	})
	if err != nil {
		t.Fatal(err)
	}

	sum := r.Run(context.Background(), []string{srv.URL + "/1", srv.URL + "/2", srv.URL + "/3"})
	if sum.Counts.BreakerTrips != 1 || sum.Counts.Requests5xx != 2 {
		t.Fatalf("breaker seharusnya trip tepat 1 kali setelah 2x 503: %+v", sum.Counts)
	}
}
