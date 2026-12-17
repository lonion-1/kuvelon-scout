package scope

import (
	"net/http"
	"testing"
)

func TestRedirectGuard(t *testing.T) {
	b := Bundle{Hosts: []string{"example.com"}, Out: []string{"admin.example.com"}}
	var hops int
	guard := RedirectGuard(b, RedirectPolicy{
		MaxHop:             2,
		AllowHTTPDowngrade: false,
		AllowedPorts:       map[int]bool{80: true, 443: true},
		OnHop:              func(_, _ string, _ int) { hops++ },
	})

	prev, _ := http.NewRequest(http.MethodGet, "https://a.example.com/", nil)

	// 1. Scheme non-HTTP wajib ditolak.
	rFile, _ := http.NewRequest(http.MethodGet, "file:///etc/passwd", nil)
	if err := guard(rFile, []*http.Request{prev}); err == nil {
		t.Fatal("seharusnya menolak file://")
	}

	// 2. Downgrade HTTPS -> HTTP wajib ditolak.
	rDown, _ := http.NewRequest(http.MethodGet, "http://a.example.com/login", nil)
	if err := guard(rDown, []*http.Request{prev}); err == nil {
		t.Fatal("seharusnya menolak downgrade https->http")
	}

	// 3. Port liar wajib ditolak.
	rPort, _ := http.NewRequest(http.MethodGet, "https://a.example.com:8443/", nil)
	if err := guard(rPort, []*http.Request{prev}); err == nil {
		t.Fatal("seharusnya menolak port 8443")
	}

	// 4. Lintas host dalam scope: header sensitif wajib di-scrub & hop tercatat.
	rCross, _ := http.NewRequest(http.MethodGet, "https://b.example.com/next", nil)
	rCross.Header.Set("Authorization", "Bearer rahasia")
	rCross.Header.Set("Cookie", "sid=123")
	if err := guard(rCross, []*http.Request{prev}); err != nil {
		t.Fatalf("redirect sesama scope seharusnya lolos, dapat %v", err)
	}
	if rCross.Header.Get("Authorization") != "" || rCross.Header.Get("Cookie") != "" {
		t.Fatal("header sensitif tidak di-scrub saat pindah host")
	}
	if hops != 1 {
		t.Fatalf("diharapkan 1 hop tercatat, dapat %d", hops)
	}

	// 5. Batas MaxHop=2 tidak off-by-one (len(via)=2 masih lolos, len(via)=3 ditolak).
	if err := guard(rCross, []*http.Request{prev, prev}); err != nil {
		t.Fatalf("hop ke-2 seharusnya masih lolos: %v", err)
	}
	if err := guard(rCross, []*http.Request{prev, prev, prev}); err == nil {
		t.Fatal("hop ke-3 seharusnya ditolak")
	}
}
