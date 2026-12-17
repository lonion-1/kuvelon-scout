package redact

import "testing"

func TestScrubAllow(t *testing.T) {
	if Scrub("Bearer abc.def") != "Bearer ***" {
		t.Fatal(Scrub("Bearer abc.def"))
	}
	h := AllowHeaders(map[string][]string{"Server": {"nginx"}, "Date": {"x"}, "CF-Ray": {"y"}})
	if len(h) != 1 || h["server"] != "nginx" {
		t.Fatal(h)
	}
}
