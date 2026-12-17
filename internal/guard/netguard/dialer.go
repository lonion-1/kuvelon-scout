package netguard

import (
	"context"
	"net"
	"time"
)

// PinDialer dials a pre-checked IP; caller sets TLS ServerName/Host.
// Pinning is inactive when an external proxy is used (documented).
func PinDialer(ips []net.IP, port string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		var last error
		for _, ip := range ips {
			c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
			if err == nil {
				return c, nil
			}
			last = err
		}
		return nil, last
	}
}
