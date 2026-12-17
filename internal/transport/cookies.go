package transport

import (
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	maxCookiesPerHost = 64
	maxCookieHosts    = 256
	maxCookieBytes    = 4096
)

type storedCookie struct {
	name    string
	value   string
	path    string
	secure  bool
	expires time.Time // zero = session cookie
}

// HostCookieJar mengisolasi cookie secara ketat per host eksak tanpa berbagi lintas subdomain.
type HostCookieJar struct {
	mu     sync.Mutex
	byHost map[string][]storedCookie
	nowFn  func() time.Time
}

// NewCookieJar mengembalikan nil saat disabled (default-off) atau HostCookieJar terisolasi saat aktif.
func NewCookieJar(enabled bool) http.CookieJar {
	if !enabled {
		return nil
	}
	return &HostCookieJar{
		byHost: make(map[string][]storedCookie),
		nowFn:  time.Now,
	}
}

func jarHostKey(u *url.URL) string {
	if u == nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
}

func defaultCookiePath(reqPath string) string {
	if reqPath == "" || !strings.HasPrefix(reqPath, "/") {
		return "/"
	}
	idx := strings.LastIndexByte(reqPath, '/')
	if idx <= 0 {
		return "/"
	}
	return reqPath[:idx]
}

func cookieMatchesPath(reqPath, cookiePath string) bool {
	if reqPath == "" {
		reqPath = "/"
	}
	if reqPath == cookiePath {
		return true
	}
	if strings.HasPrefix(reqPath, cookiePath) {
		if strings.HasSuffix(cookiePath, "/") {
			return true
		}
		if len(reqPath) > len(cookiePath) && reqPath[len(cookiePath)] == '/' {
			return true
		}
	}
	return false
}

// SetCookies menyimpan cookie strictly di bawah host eksak URL respons dan mengabaikan atribut Domain lintas subdomain.
func (j *HostCookieJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	host := jarHostKey(u)
	if host == "" || len(cookies) == 0 {
		return
	}

	j.mu.Lock()
	defer j.mu.Unlock()

	now := j.nowFn()
	existing, exists := j.byHost[host]
	if !exists && len(j.byHost) >= maxCookieHosts {
		return
	}

	// Bersihkan cookie yang sudah kedaluwarsa lebih dulu.
	kept := make([]storedCookie, 0, len(existing))
	for _, sc := range existing {
		if !sc.expires.IsZero() && !sc.expires.After(now) {
			continue
		}
		kept = append(kept, sc)
	}

	for _, c := range cookies {
		if c == nil || c.Name == "" || len(c.Name)+len(c.Value) > maxCookieBytes {
			continue
		}
		path := c.Path
		if path == "" || !strings.HasPrefix(path, "/") {
			path = defaultCookiePath(u.Path)
		}

		// Hapus entri lama dengan pasangan (name, path) yang sama.
		filtered := kept[:0]
		for _, sc := range kept {
			if sc.name == c.Name && sc.path == path {
				continue
			}
			filtered = append(filtered, sc)
		}
		kept = filtered

		var expires time.Time
		if c.MaxAge < 0 {
			continue
		} else if c.MaxAge > 0 {
			expires = now.Add(time.Duration(c.MaxAge) * time.Second)
		} else if !c.Expires.IsZero() {
			if !c.Expires.After(now) {
				continue
			}
			expires = c.Expires
		}

		if len(kept) >= maxCookiesPerHost {
			kept = kept[1:]
		}
		kept = append(kept, storedCookie{
			name:    c.Name,
			value:   c.Value,
			path:    path,
			secure:  c.Secure,
			expires: expires,
		})
	}

	if len(kept) == 0 {
		delete(j.byHost, host)
		return
	}
	j.byHost[host] = kept
}

// Cookies mengembalikan salinan cookie yang cocok dengan host eksak, skema, dan path permintaan.
func (j *HostCookieJar) Cookies(u *url.URL) []*http.Cookie {
	host := jarHostKey(u)
	if host == "" {
		return nil
	}

	j.mu.Lock()
	defer j.mu.Unlock()

	list := j.byHost[host]
	if len(list) == 0 {
		return nil
	}
	now := j.nowFn()
	isHTTPS := strings.EqualFold(u.Scheme, "https")

	var matched []storedCookie
	alive := make([]storedCookie, 0, len(list))
	for _, sc := range list {
		if !sc.expires.IsZero() && !sc.expires.After(now) {
			continue
		}
		alive = append(alive, sc)
		if sc.secure && !isHTTPS {
			continue
		}
		if cookieMatchesPath(u.Path, sc.path) {
			matched = append(matched, sc)
		}
	}
	if len(alive) == 0 {
		delete(j.byHost, host)
	} else {
		j.byHost[host] = alive
	}
	if len(matched) == 0 {
		return nil
	}

	sort.SliceStable(matched, func(i, j int) bool {
		if len(matched[i].path) != len(matched[j].path) {
			return len(matched[i].path) > len(matched[j].path)
		}
		return matched[i].name < matched[j].name
	})

	out := make([]*http.Cookie, len(matched))
	for i, sc := range matched {
		out[i] = &http.Cookie{
			Name:  sc.name,
			Value: sc.value,
		}
	}
	return out
}
