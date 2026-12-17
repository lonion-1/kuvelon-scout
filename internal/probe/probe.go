package probe

import (
	"crypto/sha256"
	"encoding/hex"
	"hash/fnv"
	"regexp"
	"strings"
)

func Title(body string) string {
	m := regexp.MustCompile(`(?is)<title>(.*?)</title>`).FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return strings.Join(strings.Fields(m[1]), " ")
}
func WAFChallenge(status int, headers map[string]string, body string) bool {
	if status != 403 && status != 429 && status != 503 {
		return false
	}
	b := strings.ToLower(body)
	return strings.Contains(b, "captcha") || strings.Contains(b, "challenge") || strings.Contains(b, "attention required") || headers["cf-mitigated"] == "challenge"
}
func FaviconHashes(data []byte) (int32, string) {
	h := fnv.New32a()
	h.Write(data)
	s := sha256.Sum256(data)
	return int32(h.Sum32()), hex.EncodeToString(s[:])
}
func Canonical(raw string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), "/")
}
func SecurityTxtOK(body string) bool { return strings.Contains(strings.ToLower(body), "contact:") }
