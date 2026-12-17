package robots

import "testing"

func TestParse(t *testing.T) {
	r := Parse("User-agent: *\nDisallow: /admin\n")
	if r.Allowed("/admin/x") || !r.Allowed("/ok") {
		t.Fatal(r)
	}
}
