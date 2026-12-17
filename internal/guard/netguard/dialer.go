package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"
)

// ErrUnsupportedNetwork dikembalikan jika network bukan tcp/tcp4/tcp6.
var ErrUnsupportedNetwork = errors.New("unsupported network")

// ErrBlockedHost dikembalikan jika host di luar scope allowlist.
var ErrBlockedHost = errors.New("host out of scope")

// ErrBlockedPort dikembalikan jika port tidak ada di allowlist port.
var ErrBlockedPort = errors.New("port not allowed")

// SafeDialerConfig menyimpan aturan untuk SafeDialer dinamis.
// Catatan: pinning DNS lokal tidak aktif bila proxy eksternal dipakai.
type SafeDialerConfig struct {
	Resolver     Resolver
	DialTimeout  time.Duration
	KeepAlive    time.Duration
	AllowHost    func(host string) bool
	AllowedPorts map[int]bool
}

// SafeDialer membuat DialContext dinamis yang mem-parse addr pada setiap koneksi/redirect,
// memvalidasi scope + port, me-resolve DNS saat dial, memeriksa seluruh IP, lalu mem-pin IP
// yang lolos cek sekaligus memasang Control guard sebelum syscall connect.
func SafeDialer(cfg SafeDialerConfig) func(ctx context.Context, network, addr string) (net.Conn, error) {
	timeout := cfg.DialTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	d := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: cfg.KeepAlive,
		Control: func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			parsed, err := netip.ParseAddr(host)
			if err != nil {
				return ErrBlockedIP
			}
			if BlockedAddr(parsed) {
				return ErrBlockedIP
			}
			return nil
		},
	}

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		switch network {
		case "tcp", "tcp4", "tcp6":
		default:
			return nil, ErrUnsupportedNetwork
		}

		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		portNum, err := strconv.Atoi(portStr)
		if err != nil || portNum < 1 || portNum > 65535 {
			return nil, ErrBlockedPort
		}
		if len(cfg.AllowedPorts) > 0 && !cfg.AllowedPorts[portNum] {
			return nil, ErrBlockedPort
		}
		if cfg.AllowHost != nil && !cfg.AllowHost(host) {
			return nil, ErrBlockedHost
		}

		ips, err := ResolveChecked(ctx, cfg.Resolver, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, ErrNoIP
		}

		var lastErr error
		for _, ip := range ips {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			target := net.JoinHostPort(ip.String(), portStr)
			conn, err := d.DialContext(ctx, "tcp", target)
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			return nil, ErrNoIP
		}
		return nil, lastErr
	}
}
