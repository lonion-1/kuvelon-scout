package robots

import (
	"errors"
	"testing"
	"time"
)

func TestParseForAgent_GroupSeparationAndComments(t *testing.T) {
	body := "\xef\xbb\xbf# komentar awal\r\n" +
		"Disallow: /sebelum-ua\r\n" +
		"User-agent: BadBot\r\n" +
		"Disallow: /\r\n" +
		"\r\n" +
		"User-agent: *\r\n" +
		"Disallow: /admin # rahasia\r\n" +
		"Allow: /admin/public\r\n" +
		"Crawl-delay: 2.5\r\n"

	r := ParseForAgent(body, "kuvelon-scout/1.0")
	if !r.Allowed("/index.html") {
		t.Fatal("aturan BadBot tidak boleh memblokir kuvelon-scout")
	}
	if !r.Allowed("/sebelum-ua") {
		t.Fatal("aturan sebelum User-agent wajib diabaikan")
	}
	if r.Allowed("/admin/secret") {
		t.Fatal("/admin/secret seharusnya diblokir (komentar # wajib dibuang)")
	}
	if !r.Allowed("/admin/public/info") {
		t.Fatal("/admin/public/info seharusnya diizinkan (longest-match Allow)")
	}
	if r.CrawlDelay != 2500*time.Millisecond {
		t.Fatalf("CrawlDelay diharapkan 2.5s, dapat %v", r.CrawlDelay)
	}
}

func TestParseForAgent_SpecificOverridesWildcardAndMerges(t *testing.T) {
	body := `
User-agent: kuvelon-scout
Disallow:

User-agent: kuvelon-scout
Disallow: /private/

User-agent: *
Disallow: /
`
	r := ParseForAgent(body, "kuvelon-scout/2.0")
	if !r.Allowed("/public") {
		t.Fatal("grup spesifik harus menimpa wildcard *")
	}
	if r.Allowed("/private/data") {
		t.Fatal("grup kedua kuvelon-scout harus digabung")
	}
}

func TestAllowed_WildcardEndAnchorAndTieBreak(t *testing.T) {
	body := `
User-agent: *
Disallow: /*.pdf$
Disallow: /exact$
Disallow: /tie
Allow: /tie
Disallow: /a*b
`
	r := Parse(body)
	if r.Allowed("/docs/report.pdf") {
		t.Fatal("/*.pdf$ seharusnya memblokir .pdf")
	}
	if !r.Allowed("/docs/report.pdf?download=1") {
		t.Fatal("/*.pdf$ tidak boleh memblokir jika ada query sesudah .pdf")
	}
	if r.Allowed("/exact") {
		t.Fatal("/exact$ seharusnya memblokir /exact")
	}
	if !r.Allowed("/exact/more") {
		t.Fatal("/exact$ tidak boleh memblokir /exact/more")
	}
	if !r.Allowed("/tie") {
		t.Fatal("Allow wajib menang saat panjang pola seri")
	}
	if r.Allowed("/axxxb/tail") {
		t.Fatal("/a*b tanpa $ seharusnya memblokir prefix /axxxb/tail")
	}
}

func TestCache_TTLAndLRUEviction(t *testing.T) {
	if _, err := NewCache(0, 10); !errors.Is(err, ErrInvalidCacheConfig) {
		t.Fatalf("ttl 0 seharusnya error, dapat %v", err)
	}
	if _, err := NewCache(time.Hour, 0); !errors.Is(err, ErrInvalidCacheConfig) {
		t.Fatalf("maxEntries 0 seharusnya error, dapat %v", err)
	}

	c, err := NewCache(10*time.Minute, 2)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	c.nowFn = func() time.Time { return now }

	c.Put("a.example", Parse("User-agent: *\nDisallow: /a"))
	c.Put("b.example", Parse("User-agent: *\nDisallow: /b"))
	// Akses a.example agar b.example menjadi LRU.
	if _, ok := c.Get("A.EXAMPLE."); !ok {
		t.Fatal("a.example seharusnya ada di cache")
	}
	c.Put("c.example", Parse("User-agent: *\nDisallow: /c"))

	if _, ok := c.Get("b.example"); ok {
		t.Fatal("b.example (LRU) seharusnya tergeser saat melebihi maxEntries")
	}
	if c.Len() != 2 {
		t.Fatalf("diharapkan 2 entri, dapat %d", c.Len())
	}

	// Majukan waktu melewati TTL agar kedaluwarsa tanpa sleep.
	now = now.Add(11 * time.Minute)
	if _, ok := c.Get("a.example"); ok {
		t.Fatal("a.example seharusnya sudah kedaluwarsa")
	}
	if c.Len() != 1 {
		t.Fatalf("entri kedaluwarsa wajib dibersihkan dari map, sisa=%d", c.Len())
	}
}
