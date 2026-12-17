package netguard

import (
	"context"
	"errors"
	"net"
)

var ErrBlockedIP = errors.New("blocked ip")
var ErrNoIP = errors.New("no ip")

type Resolver interface {
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
}

func ResolveChecked(ctx context.Context, r Resolver, host string) ([]net.IP, error) {
	if r == nil {
		r = net.DefaultResolver
	}
	ips, err := r.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if err := CheckIPs(ips); err != nil {
		return nil, err
	}
	return ips, nil
}
