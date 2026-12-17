package netguard

import "net"

func BlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	if ip.String() == "169.254.169.254" {
		return true
	}
	return false
}
func CheckIPs(ips []net.IP) error {
	if len(ips) == 0 {
		return ErrNoIP
	}
	for _, ip := range ips {
		if BlockedIP(ip) {
			return ErrBlockedIP
		}
	}
	return nil
}
