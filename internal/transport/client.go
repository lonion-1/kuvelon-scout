package transport

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	defaultHTTPTimeout         = 15 * time.Second
	maxHTTPTimeout             = 60 * time.Second
	defaultMaxRedirects        = 5
	maxRedirectsCap            = 10
	defaultMaxBodyBytes        = 2 * 1024 * 1024  // 2 MiB
	maxBodyBytesCap            = 16 * 1024 * 1024 // 16 MiB
	defaultMaxDecompressedByte = 8 * 1024 * 1024  // 8 MiB
	maxDecompressedBytesCap    = 32 * 1024 * 1024 // 32 MiB
	maxRedirectWalk            = 64
)

var (
	// ErrDialerRequired mencegah fallback diam-diam ke net.Dialer bebas saat proxy tidak aktif.
	ErrDialerRequired = errors.New("DialContext wajib diisi saat koneksi langsung tanpa proxy")
	// ErrNilRequest dikembalikan saat req atau req.URL bernilai nil.
	ErrNilRequest = errors.New("request HTTP kosong atau URL tidak ada")
	// ErrUnsupportedScheme dikembalikan saat skema target bukan http atau https.
	ErrUnsupportedScheme = errors.New("skema URL target harus http atau https")
)

// ClientConfig menampung parameter pembuatan Client HTTP yang aman dan terkendali.
type ClientConfig struct {
	Timeout              time.Duration
	MaxRedirects         int
	MaxBodyBytes         int64
	MaxDecompressedBytes int64
	FollowCookies        bool
	InsecureTLS          bool
	ProxyURL             string
	UserAgent            string
	Headers              []string
	// DialContext wajib diisi (mis. SafeDialer dari netguard) ketika ProxyURL kosong.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// CheckRedirect opsional (mis. RedirectGuard dari scope); bila nil, seluruh redirect ditolak.
	CheckRedirect func(req *http.Request, via []*http.Request) error
}

// Response menyimpan hasil pembacaan respons HTTP yang sudah dibatasi ukuran dan dekompresinya.
type Response struct {
	StatusCode    int
	Proto         string
	Headers       http.Header
	Body          []byte
	RawBytes      int64
	Decompressed  bool
	Truncated     bool
	FinalURL      string
	RedirectCount int
	ContentLength int64
	TLS           *TLSSummary
	Duration      time.Duration
}

// Client membungkus http.Client dengan kontrol header, cookie per-host, TLS, proxy, dan batas body/gzip.
type Client struct {
	httpClient           *http.Client
	headers              *HeaderPolicy
	proxy                ProxyInfo
	maxBodyBytes         int64
	maxDecompressedBytes int64
	nowFn                func() time.Time
}

// NewClient memvalidasi ClientConfig secara fail-closed dan membangun Client siap pakai lintas goroutine.
func NewClient(cfg ClientConfig) (*Client, error) {
	proxyURL, proxyInfo, err := ParseProxy(cfg.ProxyURL)
	if err != nil {
		return nil, err
	}
	if !proxyInfo.Enabled && cfg.DialContext == nil {
		return nil, ErrDialerRequired
	}

	headers, err := NewHeaderPolicy(cfg.UserAgent, cfg.Headers)
	if err != nil {
		return nil, err
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	if timeout > maxHTTPTimeout {
		timeout = maxHTTPTimeout
	}

	maxRedirects := cfg.MaxRedirects
	if maxRedirects < 0 {
		return nil, errors.New("max_redirects tidak boleh negatif")
	}
	if maxRedirects == 0 {
		maxRedirects = defaultMaxRedirects
	}
	if maxRedirects > maxRedirectsCap {
		maxRedirects = maxRedirectsCap
	}

	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = defaultMaxBodyBytes
	}
	if maxBody > maxBodyBytesCap {
		maxBody = maxBodyBytesCap
	}

	maxDecomp := cfg.MaxDecompressedBytes
	if maxDecomp <= 0 {
		maxDecomp = defaultMaxDecompressedByte
	}
	if maxDecomp < maxBody {
		maxDecomp = maxBody
	}
	if maxDecomp > maxDecompressedBytesCap {
		maxDecomp = maxDecompressedBytesCap
	}

	tr := &http.Transport{
		TLSClientConfig:       BuildTLSConfig(cfg.InsecureTLS),
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
	}
	if proxyURL != nil {
		tr.Proxy = http.ProxyURL(proxyURL)
	}
	if cfg.DialContext != nil {
		tr.DialContext = cfg.DialContext
	}

	userCheck := cfg.CheckRedirect
	checkRedirect := func(req *http.Request, via []*http.Request) error {
		if userCheck == nil {
			return http.ErrUseLastResponse
		}
		if len(via) >= maxRedirects {
			return fmt.Errorf("jumlah redirect melampaui batas %d", maxRedirects)
		}
		if err := userCheck(req, via); err != nil {
			return err
		}
		// Pertahankan User-Agent dan header wajib program pada hop redirect yang telah disetujui.
		headers.Apply(req)
		return nil
	}

	return &Client{
		httpClient: &http.Client{
			Transport:     tr,
			Jar:           NewCookieJar(cfg.FollowCookies),
			Timeout:       timeout,
			CheckRedirect: checkRedirect,
		},
		headers:              headers,
		proxy:                proxyInfo,
		maxBodyBytes:         maxBody,
		maxDecompressedBytes: maxDecomp,
		nowFn:                time.Now,
	}, nil
}

// ProxyInfo mengembalikan status proxy dan apakah DNS pinning lokal aktif.
func (c *Client) ProxyInfo() ProxyInfo {
	return c.proxy
}

// CloseIdleConnections membersihkan koneksi idle pada transport internal.
func (c *Client) CloseIdleConnections() {
	if c == nil || c.httpClient == nil {
		return
	}
	c.httpClient.CloseIdleConnections()
}

// Do menjalankan permintaan HTTP sambil menerapkan header wajib dan batas baca/dekompresi gzip.
func (c *Client) Do(req *http.Request) (*Response, error) {
	if req == nil || req.URL == nil {
		return nil, ErrNilRequest
	}
	scheme := strings.ToLower(req.URL.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, ErrUnsupportedScheme
	}

	c.headers.Apply(req)
	start := c.nowFn()
	resp, err := c.httpClient.Do(req)
	dur := c.nowFn().Sub(start)
	if err != nil {
		return nil, err
	}
	defer func() {
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
	}()

	var raw []byte
	var rawTruncated bool
	if resp.Body != nil {
		raw, err = io.ReadAll(io.LimitReader(resp.Body, c.maxBodyBytes+1))
		if err != nil {
			return nil, fmt.Errorf("baca body respons gagal: %w", err)
		}
		if int64(len(raw)) > c.maxBodyBytes {
			raw = raw[:c.maxBodyBytes]
			rawTruncated = true
		}
	}

	body := raw
	truncated := rawTruncated
	decompressed := false

	enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	if enc == "gzip" && len(raw) > 0 {
		gz, gzErr := gzip.NewReader(bytes.NewReader(raw))
		if gzErr != nil {
			if !rawTruncated {
				return nil, fmt.Errorf("header gzip tidak valid: %w", gzErr)
			}
		} else {
			dec, decErr := io.ReadAll(io.LimitReader(gz, c.maxDecompressedBytes+1))
			_ = gz.Close()
			if decErr != nil && !rawTruncated {
				return nil, fmt.Errorf("dekompresi gzip gagal: %w", decErr)
			}
			if int64(len(dec)) > c.maxDecompressedBytes {
				dec = dec[:c.maxDecompressedBytes]
				truncated = true
			}
			body = dec
			decompressed = true
		}
	}

	var finalURL string
	var redirectCount int
	if resp.Request != nil {
		if resp.Request.URL != nil {
			finalURL = resp.Request.URL.String()
		}
		for prev := resp.Request.Response; prev != nil && redirectCount < maxRedirectWalk; {
			redirectCount++
			if prev.Request == nil {
				break
			}
			prev = prev.Request.Response
		}
	}

	return &Response{
		StatusCode:    resp.StatusCode,
		Proto:         resp.Proto,
		Headers:       resp.Header.Clone(),
		Body:          body,
		RawBytes:      int64(len(raw)),
		Decompressed:  decompressed,
		Truncated:     truncated,
		FinalURL:      finalURL,
		RedirectCount: redirectCount,
		ContentLength: resp.ContentLength,
		TLS:           SummarizeTLS(resp.TLS, c.nowFn()),
		Duration:      dur,
	}, nil
}
