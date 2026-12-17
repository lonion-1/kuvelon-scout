package robots

import (
	"math"
	"strconv"
	"strings"
	"time"
)

const (
	utf8BOM       = "\xef\xbb\xbf"
	maxCrawlDelay = 24 * time.Hour
)

type rule struct {
	pattern string
	allow   bool
}

type group struct {
	agents     []string
	rules      []rule
	crawlDelay time.Duration
}

// Rules menyimpan aturan robots.txt hasil seleksi grup User-agent sesuai RFC 9309.
// Catatan: CrawlDelay hanya boleh memperlambat laju, tidak pernah melonggarkan hard cap 1 rps.
type Rules struct {
	Disallow   []string
	Allow      []string
	CrawlDelay time.Duration
	rules      []rule
}

// Parse mem-parse robots.txt khusus grup wildcard "*" untuk kompatibilitas pemanggil sederhana.
func Parse(body string) Rules {
	return ParseForAgent(body, "*")
}

// ParseForAgent mem-parse robots.txt mengikuti pengelompokan User-agent RFC 9309:
// mendukung UTF-8 BOM, komentar "#", prioritas product token terpanjang, wildcard "*",
// dan penggabungan beberapa grup agen yang cocok.
func ParseForAgent(body, userAgent string) Rules {
	body = strings.TrimPrefix(body, utf8BOM)
	body = strings.ReplaceAll(body, "\r\n", "\n")
	body = strings.ReplaceAll(body, "\r", "\n")

	var groups []group
	var cur *group
	inRules := false

	for _, line := range strings.Split(body, "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		field := strings.ToLower(strings.TrimSpace(line[:colon]))
		value := strings.TrimSpace(line[colon+1:])

		switch field {
		case "user-agent":
			if value == "" {
				continue
			}
			if cur == nil || inRules {
				groups = append(groups, group{})
				cur = &groups[len(groups)-1]
				inRules = false
			}
			cur.agents = append(cur.agents, strings.ToLower(value))
		case "allow":
			if cur == nil {
				continue
			}
			inRules = true
			if value != "" {
				cur.rules = append(cur.rules, rule{pattern: value, allow: true})
			}
		case "disallow":
			if cur == nil {
				continue
			}
			inRules = true
			if value != "" {
				cur.rules = append(cur.rules, rule{pattern: value, allow: false})
			}
		case "crawl-delay":
			if cur == nil {
				continue
			}
			inRules = true
			secs, err := strconv.ParseFloat(value, 64)
			if err != nil || math.IsNaN(secs) || math.IsInf(secs, 0) || secs < 0 {
				continue
			}
			if secs > float64(maxCrawlDelay/time.Second) {
				secs = float64(maxCrawlDelay / time.Second)
			}
			d := time.Duration(secs * float64(time.Second))
			if d > cur.crawlDelay {
				cur.crawlDelay = d
			}
		}
	}

	selected := selectGroups(groups, extractProductToken(userAgent))
	var out Rules
	for _, g := range selected {
		for _, rl := range g.rules {
			out.rules = append(out.rules, rl)
			if rl.allow {
				out.Allow = append(out.Allow, rl.pattern)
			} else {
				out.Disallow = append(out.Disallow, rl.pattern)
			}
		}
		if g.crawlDelay > out.CrawlDelay {
			out.CrawlDelay = g.crawlDelay
		}
	}
	return out
}

func extractProductToken(ua string) string {
	ua = strings.ToLower(strings.TrimSpace(ua))
	if ua == "" {
		return "*"
	}
	for i := 0; i < len(ua); i++ {
		if ua[i] == '/' || ua[i] == ' ' || ua[i] == '\t' {
			return ua[:i]
		}
	}
	return ua
}

func selectGroups(groups []group, uaToken string) []group {
	bestLen := 0
	if uaToken != "" && uaToken != "*" {
		for _, g := range groups {
			for _, ag := range g.agents {
				if ag == "*" {
					continue
				}
				if (ag == uaToken || strings.HasPrefix(uaToken, ag)) && len(ag) > bestLen {
					bestLen = len(ag)
				}
			}
		}
	}

	var matched []group
	for _, g := range groups {
		for _, ag := range g.agents {
			if bestLen > 0 {
				if ag != "*" && (ag == uaToken || strings.HasPrefix(uaToken, ag)) && len(ag) == bestLen {
					matched = append(matched, g)
					break
				}
			} else if ag == "*" {
				matched = append(matched, g)
				break
			}
		}
	}
	return matched
}

// Allowed mengevaluasi path terhadap aturan menggunakan longest-match RFC 9309.
// Bila panjang pola Allow dan Disallow seri, Allow menang.
func (r Rules) Allowed(path string) bool {
	if path == "" {
		path = "/"
	} else if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	rules := r.rules
	if len(rules) == 0 && (len(r.Allow) > 0 || len(r.Disallow) > 0) {
		rules = make([]rule, 0, len(r.Allow)+len(r.Disallow))
		for _, p := range r.Allow {
			if p != "" {
				rules = append(rules, rule{pattern: p, allow: true})
			}
		}
		for _, p := range r.Disallow {
			if p != "" {
				rules = append(rules, rule{pattern: p, allow: false})
			}
		}
	}

	bestLen := -1
	bestAllow := true
	for _, rl := range rules {
		if matchRobotsPattern(rl.pattern, path) {
			l := len(rl.pattern)
			if l > bestLen || (l == bestLen && rl.allow) {
				bestLen = l
				bestAllow = rl.allow
			}
		}
	}
	return bestAllow
}

// matchRobotsPattern mendukung wildcard "*" dan penanda akhir "$" secara iteratif (anti-ReDoS).
func matchRobotsPattern(pattern, path string) bool {
	endAnchor := false
	if strings.HasSuffix(pattern, "$") {
		endAnchor = true
		pattern = pattern[:len(pattern)-1]
	}
	if !endAnchor {
		pattern = strings.TrimRight(pattern, "*")
	}
	if pattern == "" {
		if endAnchor {
			return path == ""
		}
		return true
	}

	pi, si := 0, 0
	starIdx := -1
	matchIdx := 0

	for si < len(path) {
		if pi < len(pattern) && pattern[pi] == path[si] {
			pi++
			si++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
		if !endAnchor && pi == len(pattern) {
			return true
		}
	}

	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	if pi != len(pattern) {
		return false
	}
	if endAnchor && si != len(path) {
		return false
	}
	return true
}
