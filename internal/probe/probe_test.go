package probe

import (
	"os"
	"testing"
)

func TestFixtures(t *testing.T) {
	for _, p := range []string{"../../testdata/fixtures/favicon/icon.bin", "../../testdata/fixtures/robots/robots.txt", "../../testdata/fixtures/security/security.txt", "../../testdata/fixtures/waf_challenge/challenge.html"} {
		if _, err := os.Stat(p); err != nil {
			t.Fatal(p, err)
		}
	}
	if Title("<title> A  B </title>") != "A B" {
		t.Fatal("title")
	}
	if !WAFChallenge(403, nil, "captcha challenge") {
		t.Fatal("waf")
	}
	if WAFChallenge(200, nil, "captcha") {
		t.Fatal("waf200")
	}
	m, s := FaviconHashes([]byte("icon"))
	if m == 0 || len(s) != 64 {
		t.Fatal(m, s)
	}
}
