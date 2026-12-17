package probe

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestMurmur3_CanonicalVectors(t *testing.T) {
	// Test vector MurmurHash3_x86_32 (seed 0) yang diverifikasi per bit.
	cases := []struct {
		in   string
		want uint32
	}{
		{"", 0x00000000},
		{"a", 0x3c2569b2},
		{"abcd", 0x43ed676a},
	}
	for _, tc := range cases {
		got := murmur3Sum32([]byte(tc.in), 0)
		if got != tc.want {
			t.Errorf("murmur3(%q) = 0x%08x, diharapkan 0x%08x", tc.in, got, tc.want)
		}
	}
}

func TestWrapBase6476_AndFaviconHashes(t *testing.T) {
	if got := wrapBase6476(nil); got != "" {
		t.Fatalf("input kosong seharusnya menghasilkan string kosong, dapat %q", got)
	}
	if got := wrapBase6476([]byte("foo")); got != "Zm9v\n" {
		t.Fatalf("wrapBase6476(foo) = %q, diharapkan %q", got, "Zm9v\\n")
	}

	// 60 byte menghasilkan 80 karakter base64 -> wajib pecah 76 + '\n' + 4 + '\n'.
	wrapped := wrapBase6476(bytes.Repeat([]byte("A"), 60))
	lines := strings.Split(wrapped, "\n")
	if len(lines) != 3 || len(lines[0]) != 76 || len(lines[1]) != 4 || lines[2] != "" {
		t.Fatalf("wrapping base64 76 karakter tidak sesuai: %q", wrapped)
	}

	mmh3, sha := FaviconHashes([]byte("foo"))
	wantMMH3 := int32(murmur3Sum32([]byte("Zm9v\n"), 0))
	wantSHA := "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"
	if mmh3 != wantMMH3 {
		t.Fatalf("mmh3 favicon tidak cocok: dapat %d, diharapkan %d", mmh3, wantMMH3)
	}
	if sha != wantSHA {
		t.Fatalf("sha256 favicon tidak cocok: dapat %s, diharapkan %s", sha, wantSHA)
	}
}

func TestCanonicalURL(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{
			raw:  "https://EXAMPLE.COM:443/API/Token?id=AbC#frag",
			want: "https://example.com/API/Token?id=AbC",
		},
		{
			raw:  "http://BÜCHER.Example.:80/a/./b/../c/",
			want: "http://xn--bcher-kva.example/a/c/",
		},
		{
			raw:  "https://user:pass@example.com:8443/p?b=2&a=1",
			want: "https://example.com:8443/p?a=1&b=2",
		},
		{
			raw:  "https://[2001:db8::1]:443",
			want: "https://[2001:db8::1]/",
		},
	}
	for _, tc := range cases {
		got, err := CanonicalURL(tc.raw)
		if err != nil {
			t.Fatalf("CanonicalURL(%q) gagal: %v", tc.raw, err)
		}
		if got != tc.want {
			t.Errorf("CanonicalURL(%q) = %q, diharapkan %q", tc.raw, got, tc.want)
		}
	}

	for _, bad := range []string{"", "file:///etc/passwd", "https:///nohost", "ftp://example.com/"} {
		if _, err := CanonicalURL(bad); err == nil {
			t.Errorf("CanonicalURL(%q) seharusnya mengembalikan error", bad)
		}
	}
}

func TestExtractTitle(t *testing.T) {
	htmlBody := `<!doctype html><html><head>
<!-- <title>Fake Comment</title> -->
<script>var s = "<title>Fake Script</title>";</script>
<svg><title>Fake Icon</title></svg>
<title lang="en" data-x="a>b">  A &amp; B&#39;s
   Portal  </title>
</head><body><h1>Hi</h1></body></html>`

	got := Title(htmlBody)
	if got != "A & B's Portal" {
		t.Fatalf("Title = %q, diharapkan %q", got, "A & B's Portal")
	}

	trunc := ExtractTitle("<title>Halo🚀Dunia</title>", 5)
	if trunc != "Halo🚀" {
		t.Fatalf("truncation rune salah: dapat %q", trunc)
	}
}

func TestDetectWAF(t *testing.T) {
	// AWS WAF HTTP 202 body marker.
	if r := DetectWAF(202, nil, `<script src="https://x.token.awswaf.com/a"></script>`); !r.Challenged || r.Provider != "aws_waf" {
		t.Fatalf("AWS WAF 202 seharusnya terdeteksi, dapat %+v", r)
	}

	// AWS WAF header.
	hAWS := http.Header{}
	hAWS.Set("X-Amzn-Waf-Action", "challenge")
	if r := DetectWAF(202, hAWS, ""); !r.Challenged || r.Provider != "aws_waf" {
		t.Fatalf("header X-Amzn-Waf-Action seharusnya terdeteksi, dapat %+v", r)
	}

	// Cloudflare header case-insensitive (kanonisasi http.Header menjadi Cf-Mitigated).
	hCF := http.Header{}
	hCF.Set("cf-mitigated", "challenge")
	if r := DetectWAF(403, hCF, ""); !r.Challenged || r.Provider != "cloudflare" {
		t.Fatalf("Cf-Mitigated seharusnya terdeteksi case-insensitive, dapat %+v", r)
	}

	// Akamai body marker.
	if r := DetectWAF(403, nil, `Access Denied - Akamai Reference #18.123abc`); !r.Challenged || r.Provider != "akamai" {
		t.Fatalf("Akamai seharusnya terdeteksi, dapat %+v", r)
	}

	// Negatif: halaman login normal yang memuat kata "captcha" / "challenge".
	loginBody := `<html><body><form>Please solve this captcha challenge to login.</form></body></html>`
	for _, code := range []int{200, 403} {
		if r := DetectWAF(code, nil, loginBody); r.Challenged {
			t.Fatalf("login page status %d tidak boleh memicu false positive WAF: %+v", code, r)
		}
	}
}

func TestParseSecurityTxt(t *testing.T) {
	now := time.Date(2026, 12, 17, 13, 0, 0, 0, time.UTC)

	// HTML 404 berisi "contact:" wajib ditolak.
	if SecurityTxtOK("text/html; charset=utf-8", "<h1>404</h1><p>contact: admin@example.com</p>", now) {
		t.Fatal("HTML 404 berisi 'contact:' seharusnya gagal")
	}

	// Prose bukan line-anchored wajib ditolak.
	if SecurityTxtOK("text/plain", "Please contact: mailto:sec@example.com\nExpires: 2027-01-01T00:00:00Z\n", now) {
		t.Fatal("kalimat prose berisi 'contact:' seharusnya gagal")
	}

	// Skema http:// tidak sah pada RFC 9116.
	if SecurityTxtOK("text/plain", "Contact: http://example.com/sec\nExpires: 2027-01-01T00:00:00Z\n", now) {
		t.Fatal("skema http:// pada Contact seharusnya gagal")
	}

	// Valid aktif.
	valid := "Contact: mailto:security@example.com\nExpires: 2027-06-01T00:00:00Z\n"
	res := ParseSecurityTxt("text/plain; charset=utf-8", valid, now)
	if !res.Valid || res.Expired || len(res.Contacts) != 1 {
		t.Fatalf("security.txt valid gagal diparse: %+v", res)
	}

	// Valid tetapi kedaluwarsa.
	expired := "Contact: https://example.com/security\nExpires: 2025-01-01T00:00:00Z\n"
	resExp := ParseSecurityTxt("text/plain", expired, now)
	if !resExp.Valid || !resExp.Expired {
		t.Fatalf("security.txt kedaluwarsa seharusnya Valid=true & Expired=true, dapat %+v", resExp)
	}

	// PGP clearsign.
	pgp := "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nContact: mailto:sec@example.com\nExpires: 2027-06-01T00:00:00Z\n-----BEGIN PGP SIGNATURE-----\nabc\n-----END PGP SIGNATURE-----\n"
	if resPGP := ParseSecurityTxt("text/plain", pgp, now); !resPGP.Valid {
		t.Fatalf("security.txt PGP clearsign seharusnya valid: %+v", resPGP)
	}
}

func TestBuildFingerprint_DropsVolatileHeaders(t *testing.T) {
	h := http.Header{}
	h.Set("Server", "nginx")
	h.Set("Strict-Transport-Security", "max-age=31536000")
	h.Set("Date", "Thu, 17 Dec 2026 13:00:00 GMT")
	h.Set("CF-Ray", "12345-CGK")
	h.Set("Set-Cookie", "sid=secret")
	h.Set("X-Request-Id", "req-99")

	fp, err := BuildFingerprint(FingerprintInput{
		Status:       200,
		TLSIssuer:    "Let's Encrypt",
		TLSSAN:       []string{"b.example.com", "a.example.com", "a.example.com"},
		TLSExpiry:    time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC),
		FinalURL:     "https://EXAMPLE.COM:443/API/v1?z=2&a=1",
		Headers:      h,
		Body:         "<title>Portal</title>",
		FaviconBytes: []byte("foo"),
	})
	if err != nil {
		t.Fatalf("BuildFingerprint gagal: %v", err)
	}
	if fp.Headers["server"] != "nginx" || fp.Headers["strict-transport-security"] == "" {
		t.Fatalf("header stabil seharusnya dipertahankan: %+v", fp.Headers)
	}
	for _, vol := range []string{"date", "cf-ray", "set-cookie", "x-request-id"} {
		if _, exists := fp.Headers[vol]; exists {
			t.Errorf("header volatil %s seharusnya dibuang", vol)
		}
	}
	if len(fp.TLSSAN) != 2 || fp.TLSSAN[0] != "a.example.com" {
		t.Fatalf("TLSSAN seharusnya terurut & tanpa duplikat: %+v", fp.TLSSAN)
	}
	if fp.FinalURLCanonical != "https://example.com/API/v1?a=1&z=2" {
		t.Fatalf("FinalURLCanonical salah: %s", fp.FinalURLCanonical)
	}
}
