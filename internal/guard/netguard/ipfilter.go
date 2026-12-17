package netguard

import (
	"errors"
	"net"
	"net/netip"
)

// ErrBlockedIP dikembalikan saat IP termasuk rentang privat/loopback/metadata/non-publik.
var ErrBlockedIP = errors.New("blocked ip")

// ErrNoIP dikembalikan saat hasil resolusi DNS kosong.
var ErrNoIP = errors.New("no ip")

// blockedPrefixes berisi seluruh rentang IPv4, IPv6, dan prefix transisi yang dilarang.
var blockedPrefixes = mustParsePrefixes(
	// IPv4 non-publik / reserved / metadata
	"0.0.0.0/8",          // "this host on this network" (termasuk 0.1.2.3)
	"10.0.0.0/8",         // RFC 1918 privat
	"100.64.0.0/10",      // CGNAT (termasuk metadata Alibaba Cloud 100.100.100.200)
	"127.0.0.0/8",        // loopback
	"169.254.0.0/16",     // link-local & cloud metadata (169.254.169.254)
	"172.16.0.0/12",      // RFC 1918 privat
	"192.0.0.0/24",       // IETF protocol assignments
	"192.0.2.0/24",       // TEST-NET-1
	"192.168.0.0/16",     // RFC 1918 privat
	"198.18.0.0/15",      // benchmarking
	"198.51.100.0/24",    // TEST-NET-2
	"203.0.113.0/24",     // TEST-NET-3
	"224.0.0.0/4",        // multicast
	"240.0.0.0/4",        // reserved / future use
	"255.255.255.255/32", // limited broadcast

	// IPv6 non-publik / reserved / transisi (rawan menyelundupkan IPv4 internal)
	"::/128",         // unspecified
	"::1/128",        // loopback
	"64:ff9b::/96",   // NAT64 well-known prefix
	"64:ff9b:1::/48", // NAT64 local-use prefix
	"2001::/32",      // Teredo tunneling
	"2001:db8::/32",  // dokumentasi
	"2002::/16",      // 6to4
	"fc00::/7",       // unique local address (ULA)
	"fe80::/10",      // link-local
	"ff00::/8",       // multicast
)

func mustParsePrefixes(raw ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			panic("prefix netguard tidak valid: " + s + ": " + err.Error())
		}
		out = append(out, p)
	}
	return out
}

// BlockedAddr memeriksa apakah netip.Addr dilarang (otomatis meng-unmap IPv4-mapped IPv6).
func BlockedAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	// Normalisasi ::ffff:127.0.0.1 menjadi 127.0.0.1 sebelum dicek.
	addr = addr.Unmap()
	if addr.Zone() != "" {
		// IPv6 ber-zone (misal fe80::1%eth0) selalu lokal/non-publik.
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// BlockedIP membungkus BlockedAddr agar tetap kompatibel dengan tipe net.IP.
func BlockedIP(ip net.IP) bool {
	if len(ip) == 0 {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	return BlockedAddr(addr)
}

// CheckAddrs bersifat fail-closed: jika kosong atau satu saja IP terlarang, seluruhnya ditolak.
func CheckAddrs(addrs []netip.Addr) error {
	if len(addrs) == 0 {
		return ErrNoIP
	}
	for _, addr := range addrs {
		if BlockedAddr(addr) {
			return ErrBlockedIP
		}
	}
	return nil
}

// CheckIPs memeriksa seluruh net.IP hasil DNS (kompatibilitas caller lama).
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
