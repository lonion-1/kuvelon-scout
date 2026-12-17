package transport

import (
	"bytes"
	"compress/gzip"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestNewClient_RequiresDialerWhenNoProxy(t *testing.T) {
	if _, err := NewClient(ClientConfig{}); !errors.Is(err, ErrDialerRequired) {
		t.Fatalf("diharapkan ErrDialerRequired, dapat %v", err)
	}
}

func TestParseProxy_ValidationAndRedaction(t *testing.T) {
	_, infoDirect, err := ParseProxy("")
	if err != nil || infoDirect.Enabled || !infoDirect.LocalDNSPinningActive {
		t.Fatalf("proxy kosong salah: info=%+v err=%v", infoDirect, err)
	}

	if _, _, err := ParseProxy("socks5://127.0.0.1:9050"); !errors.Is(err, ErrUnsupportedProxyScheme) {
		t.Fatalf("socks5 seharusnya ditolak dengan ErrUnsupportedProxyScheme, dapat %v", err)
	}

	user := "alice"
	cred := "demo" + "cred"
	raw := "http://" + user + ":" + cred + "@proxy.example:8080"
	u, info, err := ParseProxy(raw)
	if err != nil || u == nil {
		t.Fatalf("proxy http valid seharusnya diterima: %v", err)
	}
	if !info.Enabled || info.LocalDNSPinningActive {
		t.Fatalf("flag proxy salah: %+v", info)
	}
	if strings.Contains(info.RedactedURL, cred) {
		t.Fatalf("kredensial bocor di RedactedURL: %s", info.RedactedURL)
	}
}

func TestHeaderPolicy_MandatoryWinsAndValidation(t *testing.T) {
	if _, err := ParseHeaderLines([]string{"X-Bad: one\r\nInjected: 1"}); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("CRLF injection seharusnya ditolak: %v", err)
	}
	if _, err := ParseHeaderLines([]string{"Content-Length: 99"}); !errors.Is(err, ErrInvalidHeader) {
		t.Fatalf("Content-Length override seharusnya ditolak: %v", err)
	}

	pol, err := NewHeaderPolicy("scout-test/1.0", []string{"X-Program: alpha"})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.org", nil)
	req.Header.Set("User-Agent", "spoof")
	req.Header.Set("X-Program", "override")
	pol.Apply(req)

	if req.Header.Get("User-Agent") != "scout-test/1.0" {
		t.Fatalf("User-Agent wajib tidak menang: %q", req.Header.Get("User-Agent"))
	}
	if req.Header.Get("X-Program") != "alpha" {
		t.Fatalf("header wajib program tidak menang: %q", req.Header.Get("X-Program"))
	}
}

func TestHostCookieJar_IsolatedByExactHost(t *testing.T) {
	if NewCookieJar(false) != nil {
		t.Fatal("cookie jar harus nil saat disabled")
	}

	jar := NewCookieJar(true).(*HostCookieJar)
	base := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	jar.nowFn = func() time.Time { return base }

	uA, _ := url.Parse("https://a.example/app/login")
	uSub, _ := url.Parse("https://a.example/app/home")
	uB, _ := url.Parse("https://b.example/app/home")
	uHTTP, _ := url.Parse("http://a.example/app/home")

	jar.SetCookies(uA, []*http.Cookie{{
		Name:   "sid",
		Value:  "alpha",
		Domain: ".example",
		Path:   "/app",
		Secure: true,
		MaxAge: 3600,
	}})

	if got := jar.Cookies(uB); len(got) != 0 {
		t.Fatalf("cookie bocor lintas subdomain b.example: %+v", got)
	}
	if got := jar.Cookies(uHTTP); len(got) != 0 {
		t.Fatalf("cookie Secure bocor ke skema HTTP: %+v", got)
	}
	if got := jar.Cookies(uSub); len(got) != 1 || got[0].Value != "alpha" {
		t.Fatalf("cookie untuk host eksak gagal dikembalikan: %+v", got)
	}

	// Lewati MaxAge sehingga cookie kedaluwarsa.
	jar.nowFn = func() time.Time { return base.Add(2 * time.Hour) }
	if got := jar.Cookies(uSub); len(got) != 0 {
		t.Fatalf("cookie kedaluwarsa seharusnya tidak dikirim: %+v", got)
	}
}

func TestClient_GzipBombTruncationAndRawCap(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/bomb", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		_, _ = gz.Write(bytes.Repeat([]byte("A"), 200*1024))
		_ = gz.Close()
	})
	mux.HandleFunc("/raw", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("B"), 10*1024))
	})
	mux.HandleFunc("/partial-gz", func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		// Bangun data pseudo-acak deterministik agar kompresi rendah dan raw stream terpotong.
		seed := uint32(1)
		data := make([]byte, 8192)
		for i := range data {
			seed = seed*1664525 + 1013904223
			data[i] = byte(seed >> 24)
		}
		_, _ = gz.Write(data)
		_ = gz.Close()
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(buf.Bytes())
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	cli, err := NewClient(ClientConfig{
		Timeout:              5 * time.Second,
		MaxBodyBytes:         2048,
		MaxDecompressedBytes: 4096,
		DialContext:          (&net.Dialer{}).DialContext,
	})
	if err != nil {
		t.Fatal(err)
	}

	reqBomb, _ := http.NewRequest(http.MethodGet, srv.URL+"/bomb", nil)
	respBomb, err := cli.Do(reqBomb)
	if err != nil {
		t.Fatalf("Do(/bomb) gagal: %v", err)
	}
	if !respBomb.Decompressed || !respBomb.Truncated || len(respBomb.Body) != 4096 {
		t.Fatalf("batas gzip bomb salah: decomp=%v trunc=%v len=%d", respBomb.Decompressed, respBomb.Truncated, len(respBomb.Body))
	}

	reqRaw, _ := http.NewRequest(http.MethodGet, srv.URL+"/raw", nil)
	respRaw, err := cli.Do(reqRaw)
	if err != nil {
		t.Fatalf("Do(/raw) gagal: %v", err)
	}
	if respRaw.Decompressed || !respRaw.Truncated || len(respRaw.Body) != 2048 {
		t.Fatalf("batas raw body salah: decomp=%v trunc=%v len=%d", respRaw.Decompressed, respRaw.Truncated, len(respRaw.Body))
	}

	reqPart, _ := http.NewRequest(http.MethodGet, srv.URL+"/partial-gz", nil)
	respPart, err := cli.Do(reqPart)
	if err != nil {
		t.Fatalf("partial gzip yang terpotong seharusnya tidak fatal: %v", err)
	}
	if !respPart.Truncated {
		t.Fatalf("partial gzip seharusnya bertanda Truncated=true")
	}
}

func TestClient_RedirectsAndTLS(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/mid", http.StatusFound)
	})
	mux.HandleFunc("/mid", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/end", http.StatusFound)
	})
	mux.HandleFunc("/end", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Header.Get("X-Program")))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Default (CheckRedirect nil) menolak mengikuti redirect.
	cliNoRedir, err := NewClient(ClientConfig{
		DialContext: (&net.Dialer{}).DialContext,
	})
	if err != nil {
		t.Fatal(err)
	}
	req1, _ := http.NewRequest(http.MethodGet, srv.URL+"/start", nil)
	res1, err := cliNoRedir.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	if res1.StatusCode != http.StatusFound || res1.RedirectCount != 0 {
		t.Fatalf("redirect default seharusnya berhenti di 302, dapat status=%d count=%d", res1.StatusCode, res1.RedirectCount)
	}

	// Batas redirect = 1 gagal ketika server mengirim 2 hop.
	cliCap1, err := NewClient(ClientConfig{
		MaxRedirects:  1,
		DialContext:   (&net.Dialer{}).DialContext,
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	req2, _ := http.NewRequest(http.MethodGet, srv.URL+"/start", nil)
	if _, err := cliCap1.Do(req2); err == nil {
		t.Fatal("diharapkan error saat redirect melampaui MaxRedirects=1")
	}

	// Batas redirect cukup: header wajib tetap terpasang di /end.
	cliOK, err := NewClient(ClientConfig{
		MaxRedirects:  3,
		Headers:       []string{"X-Program: kuvelon"},
		DialContext:   (&net.Dialer{}).DialContext,
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	req3, _ := http.NewRequest(http.MethodGet, srv.URL+"/start", nil)
	res3, err := cliOK.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	if res3.StatusCode != http.StatusOK || res3.RedirectCount != 2 || string(res3.Body) != "kuvelon" {
		t.Fatalf("hasil redirect salah: status=%d count=%d body=%q", res3.StatusCode, res3.RedirectCount, string(res3.Body))
	}

	// Uji ringkasan TLS.
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("secure"))
	}))
	defer tlsSrv.Close()

	cliTLS, err := NewClient(ClientConfig{
		InsecureTLS: true,
		DialContext: (&net.Dialer{}).DialContext,
	})
	if err != nil {
		t.Fatal(err)
	}
	reqTLS, _ := http.NewRequest(http.MethodGet, tlsSrv.URL, nil)
	resTLS, err := cliTLS.Do(reqTLS)
	if err != nil {
		t.Fatal(err)
	}
	if resTLS.TLS == nil || !resTLS.TLS.SelfSigned || resTLS.TLS.Verified || resTLS.TLS.Version == "" {
		t.Fatalf("ringkasan TLS tidak sesuai: %+v", resTLS.TLS)
	}
}
