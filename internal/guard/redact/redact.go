package redact

import (
	"regexp"
	"strings"
)

var tokenRe = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._-]+|(github_pat_|ghp_)[A-Za-z0-9_]+`)

func Scrub(s string) string { return tokenRe.ReplaceAllString(s, "$1***") }

var StableHeaders = map[string]bool{"content-type": true, "server": true, "x-powered-by": true, "cache-control": true}

func AllowHeaders(h map[string][]string) map[string]string {
	out := map[string]string{}
	for k, v := range h {
		lk := strings.ToLower(k)
		if StableHeaders[lk] && len(v) > 0 {
			out[lk] = v[0]
		}
	}
	return out
}
