package redact

import (
	"net/http"
	"strings"
	"testing"
)

func TestScrubAllowAndHeaders_DenylistWins(t *testing.T) {
	bearerTok := "secretTok" + "en123456789"
	h := http.Header{}
	h.Set("Authorization", "Bearer "+bearerTok)
	h.Set("Cookie", "sid=abc123")
	h.Set("X-Api-Key", "kunci-rahasia")
	h.Set("Server", "nginx")
	h.Set("WWW-Authenticate", "Bearer "+bearerTok)
	h.Set("X-Custom-Note", "dibuang")

	// Sengaja masukkan header sensitif ke allowlist untuk memastikan denylist tetap menang.
	out := Headers(h, []string{"Authorization", "Cookie", "Server", "WWW-Authenticate"})
	if out["authorization"] != RedactedValue {
		t.Fatalf("authorization seharusnya %s, dapat %q", RedactedValue, out["authorization"])
	}
	if out["cookie"] != RedactedValue {
		t.Fatalf("cookie seharusnya %s, dapat %q", RedactedValue, out["cookie"])
	}
	if _, exists := out["x-api-key"]; exists {
		t.Fatal("x-api-key di luar allowlist seharusnya tidak muncul")
	}
	if _, exists := out["x-custom-note"]; exists {
		t.Fatal("header di luar allowlist seharusnya dibuang")
	}
	if out["server"] != "nginx" {
		t.Fatalf("header server seharusnya dipertahankan, dapat %q", out["server"])
	}
	if strings.Contains(out["www-authenticate"], bearerTok) {
		t.Fatalf("token pada WWW-Authenticate bocor: %q", out["www-authenticate"])
	}

	flat := ScrubAllow(map[string]string{
		"Authorization": "Bearer " + bearerTok,
		"Server":        "caddy",
		"Extra":         "skip",
	}, []string{"authorization", "server"})
	if flat["authorization"] != RedactedValue || flat["server"] != "caddy" || len(flat) != 2 {
		t.Fatalf("ScrubAllow tidak sesuai: %+v", flat)
	}
}

func TestScrubURL_PreservesPathCaseAndStripsSecrets(t *testing.T) {
	sc := Default()
	raw := "https://admin:rahasia@EXAMPLE.COM/API/v1?lang=id&access_token=xyz987&fbclid=noise&page=2#frag"
	got, err := sc.ScrubURL(raw)
	if err != nil {
		t.Fatalf("ScrubURL gagal: %v", err)
	}
	want := "https://EXAMPLE.COM/API/v1?access_token=[REDACTED]&lang=id&page=2"
	if got != want {
		t.Fatalf("ScrubURL = %q, diharapkan %q", got, want)
	}
	for _, leaked := range []string{"admin", "rahasia", "xyz987", "fbclid", "noise", "frag"} {
		if strings.Contains(got, leaked) {
			t.Errorf("bagian sensitif/asing %q ikut bocor di %q", leaked, got)
		}
	}
}

func TestScrubString_PatternsAndNoFalsePositive(t *testing.T) {
	// Token dirakit lewat penggabungan string agar tidak memicu false positive Gitleaks/Badger.
	secrets := []struct {
		name string
		val  string
	}{
		{"github_classic", "ghp" + "_" + strings.Repeat("aB12", 9)},
		{"github_pat", "github" + "_pat_" + strings.Repeat("xY90", 6)},
		{"aws_key", "AK" + "IA" + "1234567890" + "ABCDEF"},
		{"google_key", "AI" + "za" + strings.Repeat("a", 35)},
		{"slack_token", "xo" + "xb-" + "1234567890-abcdef"},
		{"age_secret", "AGE-SECRET-" + "KEY-1" + strings.Repeat("Q", 48)},
		{"jwt", "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + "." + "abcdefghijklmno"},
		{"bearer", "Bearer " + "tok" + "en123456789"},
		{"basic", "Basic " + "dXNlcjpwYXNz" + "MTIzNDU="},
		{"kv_password", `password="supersecret123"`},
		{"pem_block", "-----BEGIN " + "PRIVATE KEY-----\nDUMMY\n-----END " + "PRIVATE KEY-----"},
		{"pem_trunc", "-----BEGIN " + "RSA PRIVATE KEY-----\ntruncated"},
	}
	for _, tc := range secrets {
		if !ContainsSecret(tc.val) {
			t.Errorf("%s seharusnya terdeteksi ContainsSecret", tc.name)
		}
		scrubbed := ScrubString(tc.val)
		if scrubbed == tc.val {
			t.Errorf("%s tidak disensor: %q", tc.name, scrubbed)
		}
		// Pastikan idempoten: scrub ulang tidak mengubah teks yang sudah bersih.
		if again := ScrubString(scrubbed); again != scrubbed {
			t.Errorf("%s tidak idempoten: %q -> %q", tc.name, scrubbed, again)
		}
	}

	benign := []string{
		"Basic auth enabled on nginx",
		"public portal page",
		"Bearer token required",
	}
	for _, b := range benign {
		if ContainsSecret(b) {
			t.Errorf("teks aman %q tidak boleh memicu false positive", b)
		}
	}
}

func TestScrubAny_NestedAndDepthLimit(t *testing.T) {
	sc := New(Config{
		HeaderAllowlist: DefaultHeaderAllowlist(),
		QueryAllowlist:  DefaultQueryAllowlist(),
		ExtraDenylist:   []string{"x-internal-pin"},
	})

	nested := map[string]any{
		"title":          "Portal",
		"client_secret":  "sangat-rahasia",
		"x-internal-pin": "998877",
		"tags":           []string{"ok", "password=rahasia99"},
	}
	res := sc.ScrubAny(nested).(map[string]any)
	if res["title"] != "Portal" {
		t.Fatalf("title berubah: %v", res["title"])
	}
	if res["client_secret"] != RedactedValue || res["x-internal-pin"] != RedactedValue {
		t.Fatalf("key sensitif tidak disensor: %+v", res)
	}
	tags := res["tags"].([]string)
	if strings.Contains(tags[1], "rahasia99") {
		t.Fatalf("nilai secret di slice bocor: %q", tags[1])
	}

	// Uji batas kedalaman agar struktur terlalu dalam tidak menyebabkan stack overflow.
	deep := map[string]any{"leaf": "ok"}
	for i := 0; i < maxScrubDepth+5; i++ {
		deep = map[string]any{"next": deep}
	}
	cur := sc.ScrubAny(deep)
	truncated := false
	for i := 0; i < maxScrubDepth+5; i++ {
		if s, ok := cur.(string); ok && s == "[TRUNCATED]" {
			truncated = true
			break
		}
		m, ok := cur.(map[string]any)
		if !ok {
			break
		}
		cur = m["next"]
	}
	if !truncated {
		t.Fatal("struktur melampaui maxScrubDepth seharusnya dipotong dengan [TRUNCATED]")
	}
}
