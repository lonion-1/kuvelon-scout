package probe

import (
	"errors"
	"math"
	"net"
	"net/netip"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	punyBase        = 36
	punyTMin        = 1
	punyTMax        = 26
	punySkew        = 38
	punyDamp        = 700
	punyInitialBias = 72
	punyInitialN    = 128
	maxDNSLabelLen  = 63
)

// ErrInvalidURL dikembalikan saat URL kosong, scheme bukan http/https, atau host tidak valid.
var ErrInvalidURL = errors.New("invalid url")

// CanonicalURL menormalkan URL sesuai aturan probing:
// - lowercase HANYA pada scheme dan host (path serta query tetap peka huruf besar/kecil),
// - mengonversi label IDN menjadi Punycode (RFC 3492),
// - menghapus userinfo, fragment (#...), trailing dot host, serta port default (:80/:443),
// - merapikan dot-segment path dan mengurutkan pasangan query tanpa mengubah encoding aslinya.
func CanonicalURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ErrInvalidURL
	}

	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", ErrInvalidURL
	}

	host := u.Hostname()
	if host == "" {
		return "", ErrInvalidURL
	}

	normHost, isIPv6, err := normalizeCanonicalHost(host)
	if err != nil {
		return "", err
	}

	portStr := u.Port()
	if portStr != "" {
		portNum, err := strconv.Atoi(portStr)
		if err != nil || portNum < 1 || portNum > 65535 {
			return "", ErrInvalidURL
		}
		if (scheme == "http" && portNum == 80) || (scheme == "https" && portNum == 443) {
			portStr = ""
		} else {
			portStr = strconv.Itoa(portNum)
		}
	}

	var hostPort string
	if portStr != "" {
		hostPort = net.JoinHostPort(normHost, portStr)
	} else if isIPv6 {
		hostPort = "[" + normHost + "]"
	} else {
		hostPort = normHost
	}

	cleanPath := normalizeCanonicalPath(u.EscapedPath())
	cleanQuery := sortRawQuery(u.RawQuery)

	var b strings.Builder
	b.WriteString(scheme)
	b.WriteString("://")
	b.WriteString(hostPort)
	b.WriteString(cleanPath)
	if cleanQuery != "" {
		b.WriteByte('?')
		b.WriteString(cleanQuery)
	}
	return b.String(), nil
}

func normalizeCanonicalHost(host string) (string, bool, error) {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" {
		return "", false, ErrInvalidURL
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		unmapped := addr.Unmap()
		return unmapped.String(), unmapped.Is6(), nil
	}

	labels := strings.Split(host, ".")
	for i, lbl := range labels {
		if lbl == "" || !utf8.ValidString(lbl) {
			return "", false, ErrInvalidURL
		}
		lbl = strings.ToLower(lbl)
		if isPureASCII(lbl) {
			if len(lbl) > maxDNSLabelLen {
				return "", false, ErrInvalidURL
			}
			labels[i] = lbl
			continue
		}
		encoded, err := punycodeEncode(lbl)
		if err != nil {
			return "", false, err
		}
		ace := "xn--" + encoded
		if len(ace) > maxDNSLabelLen {
			return "", false, ErrInvalidURL
		}
		labels[i] = ace
	}
	return strings.Join(labels, "."), false, nil
}

func isPureASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func normalizeCanonicalPath(escapedPath string) string {
	if escapedPath == "" {
		return "/"
	}
	trailingSlash := strings.HasSuffix(escapedPath, "/")
	cleaned := path.Clean(escapedPath)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	if trailingSlash && cleaned != "/" {
		cleaned += "/"
	}
	return cleaned
}

func sortRawQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	rawParts := strings.Split(rawQuery, "&")
	parts := make([]string, 0, len(rawParts))
	for _, p := range rawParts {
		if p != "" {
			parts = append(parts, p)
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, "&")
}

// punycodeEncode mengimplementasikan encoding Punycode RFC 3492 untuk satu label domain.
func punycodeEncode(label string) (string, error) {
	runes := []rune(label)
	var out strings.Builder
	basicCount := 0
	for _, r := range runes {
		if r < 0x80 {
			out.WriteByte(byte(r))
			basicCount++
		}
	}
	handled := basicCount
	if basicCount > 0 {
		out.WriteByte('-')
	}

	n := punyInitialN
	delta := 0
	bias := punyInitialBias

	for handled < len(runes) {
		m := math.MaxInt32
		for _, r := range runes {
			ri := int(r)
			if ri >= n && ri < m {
				m = ri
			}
		}
		if m == math.MaxInt32 {
			return "", ErrInvalidURL
		}
		if m-n > (math.MaxInt32-delta)/(handled+1) {
			return "", ErrInvalidURL
		}
		delta += (m - n) * (handled + 1)
		n = m

		for _, r := range runes {
			ri := int(r)
			if ri < n {
				delta++
				if delta > math.MaxInt32 {
					return "", ErrInvalidURL
				}
			} else if ri == n {
				q := delta
				for k := punyBase; ; k += punyBase {
					t := punyThreshold(k, bias)
					if q < t {
						break
					}
					d := t + (q-t)%(punyBase-t)
					out.WriteByte(encodePunyDigit(d))
					q = (q - t) / (punyBase - t)
				}
				out.WriteByte(encodePunyDigit(q))
				bias = adaptPunyBias(delta, handled+1, handled == basicCount)
				delta = 0
				handled++
			}
		}
		delta++
		n++
	}
	return out.String(), nil
}

func punyThreshold(k, bias int) int {
	if k <= bias {
		return punyTMin
	}
	if k >= bias+punyTMax {
		return punyTMax
	}
	return k - bias
}

func adaptPunyBias(delta, numPoints int, firstTime bool) int {
	if firstTime {
		delta /= punyDamp
	} else {
		delta /= 2
	}
	delta += delta / numPoints
	k := 0
	limit := ((punyBase - punyTMin) * punyTMax) / 2
	for delta > limit {
		delta /= punyBase - punyTMin
		k += punyBase
	}
	return k + (((punyBase - punyTMin + 1) * delta) / (delta + punySkew))
}

func encodePunyDigit(d int) byte {
	if d < 26 {
		return byte('a' + d)
	}
	return byte('0' + (d - 26))
}
