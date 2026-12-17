package netguard

import (
	"context"
	"errors"
	"net"
	"testing"
)

type mockResolver struct {
	ips []net.IP
	err error
}

func (m mockResolver) LookupIP(_ context.Context, _, _ string) ([]net.IP, error) {
	return m.ips, m.err
}

func TestBlockedIP(t *testing.T) {
	blocked := []string{
		"0.1.2.3",
		"10.0.0.1",
		"100.100.100.200", // metadata Alibaba Cloud
		"127.0.0.1",
		"169.254.169.254",
		"172.16.0.1",
		"192.168.1.1",
		"198.18.0.1",
		"240.0.0.1",
		"::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"64:ff9b::a9fe:a9fe",
		"fc00::1",
		"fe80::1",
		"2002:7f00:0001::",
	}
	for _, s := range blocked {
		ip := net.ParseIP(s)
		if !BlockedIP(ip) {
			t.Errorf("seharusnya diblokir: %s", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"2606:2800:220:1:248:1893:25c8:1946",
	}
	for _, s := range allowed {
		ip := net.ParseIP(s)
		if BlockedIP(ip) {
			t.Errorf("seharusnya diizinkan: %s", s)
		}
	}
}

func TestResolveChecked_MultiIPAndAmbiguous(t *testing.T) {
	ctx := context.Background()

	// Satu IP publik + satu IP privat wajib ditolak seluruhnya (fail-closed).
	r := mockResolver{ips: []net.IP{net.ParseIP("93.184.216.34"), net.ParseIP("127.0.0.1")}}
	if _, err := ResolveChecked(ctx, r, "example.com"); !errors.Is(err, ErrBlockedIP) {
		t.Fatalf("diharapkan ErrBlockedIP, dapat %v", err)
	}

	// Slice kosong wajib mengembalikan ErrNoIP.
	rEmpty := mockResolver{ips: nil}
	if _, err := ResolveChecked(ctx, rEmpty, "example.com"); !errors.Is(err, ErrNoIP) {
		t.Fatalf("diharapkan ErrNoIP, dapat %v", err)
	}

	// Literal IP non-kanonis wajib ditolak.
	for _, h := range []string{"127.1", "0x7f000001", "2130706433"} {
		if _, err := ResolveChecked(ctx, r, h); !errors.Is(err, ErrAmbiguousHost) {
			t.Errorf("host %s seharusnya ErrAmbiguousHost, dapat %v", h, err)
		}
	}
}

func TestSafeDialer_RejectsBlockedAndScope(t *testing.T) {
	dial := SafeDialer(SafeDialerConfig{
		Resolver:     mockResolver{ips: []net.IP{net.ParseIP("169.254.169.254")}},
		AllowHost:    func(host string) bool { return host == "allowed.example" },
		AllowedPorts: map[int]bool{80: true, 443: true},
	})

	if _, err := dial(context.Background(), "tcp", "evil.example:443"); !errors.Is(err, ErrBlockedHost) {
		t.Fatalf("diharapkan ErrBlockedHost, dapat %v", err)
	}
	if _, err := dial(context.Background(), "tcp", "allowed.example:8080"); !errors.Is(err, ErrBlockedPort) {
		t.Fatalf("diharapkan ErrBlockedPort, dapat %v", err)
	}
	if _, err := dial(context.Background(), "tcp", "allowed.example:443"); !errors.Is(err, ErrBlockedIP) {
		t.Fatalf("diharapkan ErrBlockedIP, dapat %v", err)
	}
	if _, err := dial(context.Background(), "udp", "allowed.example:443"); !errors.Is(err, ErrUnsupportedNetwork) {
		t.Fatalf("diharapkan ErrUnsupportedNetwork, dapat %v", err)
	}
}
