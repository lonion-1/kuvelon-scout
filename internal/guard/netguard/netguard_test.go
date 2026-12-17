package netguard

import (
	"context"
	"net"
	"testing"
)

type fake struct{ ips []net.IP }

func (f fake) LookupIP(ctx context.Context, n, h string) ([]net.IP, error) { return f.ips, nil }
func TestBlocked(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.169.254", "::1", "fe80::1", "fd00::1"} {
		if !BlockedIP(net.ParseIP(s)) {
			t.Fatal(s)
		}
	}
	if BlockedIP(net.ParseIP("93.184.216.34")) {
		t.Fatal("public")
	}
}
func TestResolveAllChecked(t *testing.T) {
	_, err := ResolveChecked(context.Background(), fake{[]net.IP{net.ParseIP("93.184.216.34"), net.ParseIP("::1")}}, "x.example")
	if err == nil {
		t.Fatal("mixed v4/v6 must fail")
	}
	ips, err := ResolveChecked(context.Background(), fake{[]net.IP{net.ParseIP("93.184.216.34"), net.ParseIP("2606:2800:21f:cb07:6820:80da:af6b:8b2c")}}, "x.example")
	if err != nil || len(ips) != 2 {
		t.Fatal(err)
	}
}
