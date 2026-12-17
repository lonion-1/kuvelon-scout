package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lonion-1/kuvelon-scout/internal/config"
	"github.com/lonion-1/kuvelon-scout/internal/events"
	"github.com/lonion-1/kuvelon-scout/internal/guard/netguard"
	"github.com/lonion-1/kuvelon-scout/internal/guard/scope"
	"github.com/lonion-1/kuvelon-scout/internal/probe"
	"github.com/lonion-1/kuvelon-scout/internal/transport"
)

func testBundle() scope.Bundle {
	return scope.Bundle{
		WatchID:   "watch-test",
		Hosts:     []string{"example.org", "*.example.net"},
		Out:       []string{"admin.example.org"},
		ExpiresAt: time.Now().Add(time.Hour),
	}
}

func TestScopeCheckerFromBundle(t *testing.T) {
	sc := scopeChecker{bundle: testBundle()}
	cases := map[string]bool{
		"https://example.org/":            true,
		"https://sub.example.org/":        true, // pola polos mencakup subdomain
		"https://admin.example.org/":      false,
		"https://deep.admin.example.org/": false,
		"https://example.net/":            false, // *. hanya subdomain
		"https://api.example.net/":        true,
		"https://other.org/":              false,
		"ftp://example.org/":              false,
	}
	for raw, want := range cases {
		if got, _ := sc.Allow(raw); got != want {
			t.Errorf("Allow(%q) = %v, ingin %v", raw, got, want)
		}
	}
}

func TestVerifyScopeBundleFailClosed(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	signed := scope.Sign(testBundle(), priv)
	now := time.Now()

	if err := verifyScopeBundle(signed, true, pubB64, now); err != nil {
		t.Fatalf("bundle valid ditolak: %v", err)
	}
	if err := verifyScopeBundle(signed, true, "", now); err == nil {
		t.Fatal("strict tanpa pubkey seharusnya ditolak")
	}
	if err := verifyScopeBundle(testBundle(), true, pubB64, now); err == nil {
		t.Fatal("bundle tak bertanda tangan seharusnya ditolak saat strict")
	}
	if err := verifyScopeBundle(testBundle(), false, pubB64, now); err == nil {
		t.Fatal("pubkey terpasang harus tetap diverifikasi walau tidak strict")
	}
	expired := testBundle()
	expired.ExpiresAt = now.Add(-time.Minute)
	if err := verifyScopeBundle(expired, false, "", now); err == nil {
		t.Fatal("bundle kedaluwarsa seharusnya ditolak")
	}
	if err := verifyScopeBundle(testBundle(), false, "", now); err != nil {
		t.Fatalf("bundle dev tanpa pubkey seharusnya lolos: %v", err)
	}
}

func TestLoadScopeBundleStrictJSON(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "scope.json")
	data, _ := json.Marshal(testBundle())
	if err := os.WriteFile(good, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadScopeBundle(good); err != nil {
		t.Fatalf("bundle valid gagal dimuat: %v", err)
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"hosts":["example.org"],"asing":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadScopeBundle(bad); err == nil {
		t.Fatal("unknown field seharusnya ditolak")
	}
	empty := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(empty, []byte(`{"hosts":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadScopeBundle(empty); err == nil {
		t.Fatal("bundle tanpa host seharusnya ditolak")
	}
}

func TestRobotsCheckerCacheAndSemantics(t *testing.T) {
	var hits int
	mux := http.NewServeMux()
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte("User-agent: *\nDisallow: /private/\n"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	hostname, _, _ := net.SplitHostPort(host)

	cfg := config.DefaultRuntimeConfig()
	cfg.Program.Name = "main-test"
	bundle := scope.Bundle{Hosts: []string{hostname}, ExpiresAt: time.Now().Add(time.Hour)}
	rc, err := newRobotsChecker(cfg, bundle, (&net.Dialer{}).DialContext, scope.RedirectGuard(bundle, scope.RedirectPolicy{MaxHop: 5}))
	if err != nil {
		t.Fatal(err)
	}
	defer rc.CloseIdleConnections()

	for i := 0; i < 3; i++ {
		ok, err := rc.Allowed(context.Background(), srv.URL+"/public", cfg.EffectiveUserAgent())
		if err != nil || !ok {
			t.Fatalf("path publik seharusnya diizinkan: ok=%v err=%v", ok, err)
		}
	}
	ok, err := rc.Allowed(context.Background(), srv.URL+"/private/x", cfg.EffectiveUserAgent())
	if err != nil || ok {
		t.Fatalf("path private seharusnya ditolak robots: ok=%v err=%v", ok, err)
	}
	if hits != 1 {
		t.Fatalf("robots seharusnya di-fetch sekali lalu cache, hits=%d", hits)
	}
	if _, err := rc.Allowed(context.Background(), "https://other.org/", cfg.EffectiveUserAgent()); err == nil {
		t.Fatal("host di luar scope seharusnya error fail-closed")
	}
}

func TestRobotsChecker4xxAllow5xxBlock(t *testing.T) {
	for status, wantErr := range map[int]bool{404: false, 503: true} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
		}))
		hostname, _, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
		cfg := config.DefaultRuntimeConfig()
		cfg.Program.Name = "main-test"
		bundle := scope.Bundle{Hosts: []string{hostname}, ExpiresAt: time.Now().Add(time.Hour)}
		rc, err := newRobotsChecker(cfg, bundle, (&net.Dialer{}).DialContext, nil)
		if err != nil {
			t.Fatal(err)
		}
		ok, err := rc.Allowed(context.Background(), srv.URL+"/x", cfg.EffectiveUserAgent())
		if wantErr && err == nil {
			t.Errorf("status %d seharusnya error fail-closed", status)
		}
		if !wantErr && (err != nil || !ok) {
			t.Errorf("status %d seharusnya tanpa batasan: ok=%v err=%v", status, ok, err)
		}
		rc.CloseIdleConnections()
		srv.Close()
	}
}

func TestExtractorAdapters(t *testing.T) {
	ex := responseExtractor{}
	meta := ex.Extract("https://example.org/", &transport.Response{
		StatusCode: 403,
		Headers:    http.Header{"Cf-Mitigated": []string{"challenge"}},
		Body:       []byte("<html><head><title> Halo &amp; Dunia </title></head></html>"),
	})
	if meta.Title != "Halo & Dunia" || meta.WAF != "cloudflare" {
		t.Fatalf("meta tidak sesuai: %+v", meta)
	}
	sec := ex.SummarizeSecurityTxt([]byte("Contact: mailto:security@example.org\nExpires: 2999-01-01T00:00:00Z\n"))
	if !strings.HasPrefix(sec, "valid=true contacts=1") || strings.Contains(sec, "security@example.org") {
		t.Fatalf("ringkasan security.txt tidak aman/sesuai: %q", sec)
	}
	if got := ex.SummarizeSecurityTxt([]byte("bukan security txt")); got != "valid=false" {
		t.Fatalf("security.txt invalid: %q", got)
	}
	fav := ex.HashFavicon([]byte{0, 0, 1, 0})
	mmh3, sha := probe.FaviconHashes([]byte{0, 0, 1, 0})
	if fav != fmt.Sprintf("mmh3=%d sha256=%s", mmh3, sha) {
		t.Fatalf("hash favicon tidak sesuai: %q", fav)
	}
	if ex.HashFavicon(nil) != "" {
		t.Fatal("favicon kosong seharusnya hash kosong")
	}
}

func TestClassifyError(t *testing.T) {
	code, retry, blocked := classifyError(fmt.Errorf("dial: %w", netguard.ErrBlockedIP))
	if code != events.ErrCodeBlockedNetguard || retry || blocked != "blocked_netguard" {
		t.Fatalf("netguard: %q %v %q", code, retry, blocked)
	}
	code, _, blocked = classifyError(errors.New("redirect out of scope"))
	if code != events.ErrCodeBlockedScope || blocked != "blocked_scope" {
		t.Fatalf("redirect scope: %q %q", code, blocked)
	}
	code, retry, _ = classifyError(context.DeadlineExceeded)
	if code != events.ErrCodeTimeout || !retry {
		t.Fatalf("timeout seharusnya retryable: %q %v", code, retry)
	}
	if code, _, _ := classifyError(errors.New("aneh")); code != "" {
		t.Fatalf("error tak dikenal harus fallback kosong, dapat %q", code)
	}
}

// TestRunBlockedScopeEndToEnd menjalankan wiring penuh tanpa jaringan:
// target di luar bundle harus berhenti di scope checker, JSONL keluar ke
// stdout+file, dan health manifest tertulis.
func TestRunBlockedScopeEndToEnd(t *testing.T) {
	dir := t.TempDir()
	scopePath := filepath.Join(dir, "scope.json")
	data, _ := json.Marshal(testBundle())
	if err := os.WriteFile(scopePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "scout.toml")
	toml := "[program]\nname = \"main-test\"\n\n[scope]\nstrict_signature = false\n"
	if err := os.WriteFile(cfgPath, []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "out.jsonl")
	healthPath := filepath.Join(dir, "health.json")

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"-config", cfgPath,
		"-scope", scopePath,
		"-t", "https://other.org/",
		"-o", outPath,
		"-health", healthPath,
		"-silent",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"probe_status":"blocked_scope"`) {
		t.Fatalf("stdout JSONL tidak memuat blocked_scope: %q", stdout.String())
	}
	fileData, err := os.ReadFile(outPath)
	if err != nil || !strings.Contains(string(fileData), `"probe_status":"blocked_scope"`) {
		t.Fatalf("file JSONL tidak sesuai: err=%v data=%q", err, fileData)
	}
	healthData, err := os.ReadFile(healthPath)
	if err != nil || !strings.Contains(string(healthData), `"blocked_scope": 1`) {
		t.Fatalf("health manifest tidak sesuai: err=%v data=%q", err, healthData)
	}
}

func TestRunStrictScopeMissingPubkeyFails(t *testing.T) {
	dir := t.TempDir()
	scopePath := filepath.Join(dir, "scope.json")
	data, _ := json.Marshal(testBundle())
	if err := os.WriteFile(scopePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "scout.toml")
	// strict_signature default true; env pubkey dikosongkan eksplisit.
	t.Setenv(scopePubkeyEnv, "")
	toml := "[program]\nname = \"main-test\"\n\n[scope]\nfile = \"" + scopePath + "\"\n"
	if err := os.WriteFile(cfgPath, []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"-config", cfgPath, "-t", "https://example.org/", "-silent"}, &stdout, &stderr)
	if code == 0 {
		t.Fatal("strict tanpa pubkey seharusnya gagal fail-closed")
	}
	if stdout.Len() != 0 {
		t.Fatalf("tidak boleh ada event saat scope gagal: %q", stdout.String())
	}
}

func TestRunVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"-v"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "kuvelon-scout") {
		t.Fatalf("version: code=%d out=%q", code, stdout.String())
	}
}
