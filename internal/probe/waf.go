package probe

import (
	"net/http"
	"strings"
)

const maxWAFBodyScanBytes = 64 * 1024

// WAFResult menyimpan hasil deteksi challenge WAF terstruktur agar B01/LAB tidak tertipu.
type WAFResult struct {
	Challenged bool
	Provider   string
	Reason     string
}

// WAFChallenge mengembalikan boolean deteksi challenge WAF menggunakan header case-insensitive.
func WAFChallenge(status int, headers http.Header, body string) bool {
	return DetectWAF(status, headers, body).Challenged
}

// DetectWAF memeriksa status (termasuk HTTP 202 untuk AWS WAF), header khusus WAF
// secara case-insensitive, dan fingerprint spesifik tanpa memicu false positive
// dari kata umum "captcha"/"challenge" pada halaman login normal.
func DetectWAF(status int, headers http.Header, body string) WAFResult {
	// Cek header eksplisit lebih dulu (berlaku case-insensitive via http.Header.Get).
	if strings.EqualFold(strings.TrimSpace(headers.Get("Cf-Mitigated")), "challenge") {
		return WAFResult{Challenged: true, Provider: "cloudflare", Reason: "cf-mitigated-header"}
	}
	awsAction := strings.ToLower(strings.TrimSpace(headers.Get("X-Amzn-Waf-Action")))
	if awsAction == "challenge" || awsAction == "captcha" {
		return WAFResult{Challenged: true, Provider: "aws_waf", Reason: "x-amzn-waf-action-header"}
	}

	if status != 202 && status != 403 && status != 405 && status != 429 && status != 503 {
		return WAFResult{}
	}

	if len(body) > maxWAFBodyScanBytes {
		body = body[:maxWAFBodyScanBytes]
	}
	b := strings.ToLower(body)

	// AWS WAF (sering memakai HTTP 202 pada challenge JS).
	if status == 202 || status == 403 || status == 405 {
		if strings.Contains(b, "awswafintegration") ||
			strings.Contains(b, "token.awswaf.com") ||
			strings.Contains(b, "window.gokuprops") ||
			(strings.Contains(b, "awswaf") && strings.Contains(b, "challenge-container")) {
			return WAFResult{Challenged: true, Provider: "aws_waf", Reason: "aws-waf-body"}
		}
	}

	// Pada status 202/405 tanpa penanda AWS WAF, jangan memicu vendor lain.
	if status == 202 || status == 405 {
		return WAFResult{}
	}

	// Cloudflare.
	if strings.Contains(b, "__cf_chl_opt") ||
		strings.Contains(b, "_cf_chl_opt") ||
		strings.Contains(b, "cdn-cgi/challenge-platform") ||
		strings.Contains(b, "cf-browser-verification") ||
		(strings.Contains(b, "attention required!") && strings.Contains(b, "cloudflare")) ||
		(strings.Contains(b, "just a moment...") &&
			(strings.Contains(b, "enable javascript and cookies to continue") ||
				strings.Contains(b, "cf-ray") ||
				strings.Contains(b, "cloudflare"))) {
		return WAFResult{Challenged: true, Provider: "cloudflare", Reason: "cloudflare-body"}
	}

	// Akamai.
	if strings.Contains(b, "/_sec/cp_challenge") ||
		(strings.Contains(b, "akamai") &&
			(strings.Contains(b, "reference #") || strings.Contains(b, "edgesuite") || strings.Contains(b, "bm-verify"))) {
		return WAFResult{Challenged: true, Provider: "akamai", Reason: "akamai-body"}
	}

	// Imperva / Incapsula.
	if strings.Contains(b, "_incapsula_resource") ||
		strings.Contains(b, "incapsula incident id") ||
		strings.Contains(b, "request unsuccessful. incapsula") ||
		(headers.Get("X-Iinfo") != "" && strings.Contains(b, "visid_incap")) {
		return WAFResult{Challenged: true, Provider: "imperva", Reason: "imperva-body"}
	}

	// Sucuri.
	if (status == 403 || status == 503) &&
		(strings.Contains(b, "access denied - sucuri website firewall") ||
			strings.Contains(b, "sucuri cloudproxy")) {
		return WAFResult{Challenged: true, Provider: "sucuri", Reason: "sucuri-body"}
	}

	return WAFResult{}
}
