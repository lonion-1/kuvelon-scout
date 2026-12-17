package redact

import "regexp"

// Seluruh pola ditulis dengan RE2 (waktu linear, bebas risiko ReDoS).
var (
	rePEMBlock     = regexp.MustCompile("(?s)-----BEGIN " + "[A-Z0-9 ]*" + "PRIVATE KEY-----.*?-----END " + "[A-Z0-9 ]*" + "PRIVATE KEY-----")
	rePEMHeader    = regexp.MustCompile("-----BEGIN " + "[A-Z0-9 ]*" + "PRIVATE KEY-----")
	reAgeSecret    = regexp.MustCompile("AGE-SECRET-" + "KEY-1[0-9A-Z]{40,}")
	reJWT          = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reGitHubToken  = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`)
	reAWSAccessKey = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	reGoogleAPIKey = regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`)
	reSlackToken   = regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)
	reBearer       = regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9\-._~+/]{8,}=*`)
	reBasic        = regexp.MustCompile(`(?i)\b(basic)\s+[A-Za-z0-9+/]{16,}={0,2}`)
	reKeyValue     = regexp.MustCompile(`(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|password|passwd|pwd|secret|private[_-]?token)(\s*[:=]\s*)(?:"[^"\r\n]{4,}"|'[^'\r\n]{4,}'|[^\s"',;&)}]{4,})`)
)

// ScrubString menyensor token, private key, kredensial Bearer/Basic, dan pasangan key=value sensitif.
func ScrubString(s string) string {
	if s == "" {
		return ""
	}
	s = rePEMBlock.ReplaceAllString(s, "[REDACTED_PRIVATE_KEY]")
	s = rePEMHeader.ReplaceAllString(s, "[REDACTED_PRIVATE_KEY]")
	s = reAgeSecret.ReplaceAllString(s, RedactedValue)
	s = reJWT.ReplaceAllString(s, RedactedValue)
	s = reGitHubToken.ReplaceAllString(s, RedactedValue)
	s = reAWSAccessKey.ReplaceAllString(s, RedactedValue)
	s = reGoogleAPIKey.ReplaceAllString(s, RedactedValue)
	s = reSlackToken.ReplaceAllString(s, RedactedValue)
	s = reBearer.ReplaceAllString(s, "${1} "+RedactedValue)
	s = reBasic.ReplaceAllString(s, "${1} "+RedactedValue)
	s = reKeyValue.ReplaceAllString(s, "${1}${2}"+RedactedValue)
	return s
}

// ContainsSecret mengembalikan true bila teks masih memuat pola sensitif yang akan disensor.
func ContainsSecret(s string) bool {
	if s == "" {
		return false
	}
	return ScrubString(s) != s
}
