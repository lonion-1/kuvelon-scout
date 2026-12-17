package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultDNSTimeout dipakai bila caller mengirim ctx tanpa deadline.
	DefaultDNSTimeout = 5 * time.Second
	// DefaultMaxResolvedIPs membatasi jumlah IP hasil lookup untuk mencegah ledakan dial.
	DefaultMaxResolvedIPs = 32
)

// ErrAmbiguousHost dikembalikan saat host berupa literal IP non-kanonis (mis. 127.1 atau hex/oktal).
var ErrAmbiguousHost = errors.New("ambiguous host literal")

// ErrTooManyIPs dikembalikan saat jumlah IP hasil lookup melebihi batas keamanan.
var ErrTooManyIPs = errors.New("too many resolved ips")

// Resolver adalah antarmuka lookup DNS agar mudah di-mock saat pengujian.
type Resolver interface {
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
}

// ResolveChecked memvalidasi host, memberi deadline default, membatasi jumlah IP,
// lalu memeriksa seluruh IPv4/IPv6 hasil resolusi secara fail-closed.
func ResolveChecked(ctx context.Context, r Resolver, host string) ([]net.IP, error) {
	host = strings.TrimSpace(host)
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return nil, ErrAmbiguousHost
	}

	// Cek apakah host merupakan literal IP kanonis.
	if addr, err := netip.ParseAddr(host); err == nil {
		if BlockedAddr(addr) {
			return nil, ErrBlockedIP
		}
		return []net.IP{net.IP(addr.Unmap().AsSlice())}, nil
	}

	// Tolak literal IPv4 ambigu seperti 127.1, 0x7f000001, atau 0177.0.0.1.
	if looksLikeNonCanonicalIPLiteral(host) {
		return nil, ErrAmbiguousHost
	}

	if r == nil {
		r = net.DefaultResolver
	}

	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultDNSTimeout)
		defer cancel()
	}

	ips, err := r.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(ips) > DefaultMaxResolvedIPs {
		return nil, ErrTooManyIPs
	}
	if err := CheckIPs(ips); err != nil {
		return nil, err
	}
	return ips, nil
}

func looksLikeNonCanonicalIPLiteral(host string) bool {
	if strings.HasPrefix(strings.ToLower(host), "0x") {
		return true
	}
	// Jika seluruh karakter hanya angka, titik, atau 'x'/'X' (mis. 127.1 atau 2130706433).
	if _, err := strconv.ParseUint(host, 0, 64); err == nil {
		return true
	}
	parts := strings.Split(host, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return false
	}
	allNumeric := true
	for _, p := range parts {
		if p == "" {
			return true
		}
		if _, err := strconv.ParseUint(p, 0, 64); err != nil {
			allNumeric = false
			break
		}
	}
	// Karena netip.ParseAddr sudah gagal di atas, kombinasi numerik ini pasti non-kanonis.
	return allNumeric
}
