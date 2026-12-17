package probe

import (
	"mime"
	"net/url"
	"strings"
	"time"
	"unicode"
)

const securityTxtUTF8BOM = "\xef\xbb\xbf"

// SecurityTxt menyimpan hasil parsing terstruktur file /.well-known/security.txt (RFC 9116).
type SecurityTxt struct {
	Valid      bool
	Contacts   []string
	Expires    time.Time
	HasExpires bool
	Expired    bool
	Policy     []string
	Canonical  []string
	Reason     string
}

// SecurityTxtOK memeriksa apakah respons memenuhi syarat struktur dasar RFC 9116.
func SecurityTxtOK(contentType, body string, now time.Time) bool {
	return ParseSecurityTxt(contentType, body, now).Valid
}

// ParseSecurityTxt memvalidasi Content-Type text/plain, menangani PGP clearsign bila ada,
// serta mem-parse field line-anchored RFC 9116 (Contact wajib skema https/mailto/tel, Expires RFC 3339).
func ParseSecurityTxt(contentType, body string, now time.Time) SecurityTxt {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.EqualFold(mediaType, "text/plain") {
		return SecurityTxt{Valid: false, Reason: "content-type bukan text/plain"}
	}

	body = strings.TrimPrefix(body, securityTxtUTF8BOM)
	body = strings.ReplaceAll(body, "\r\n", "\n")
	body = strings.ReplaceAll(body, "\r", "\n")

	lines := unwrapPGPClearsign(strings.Split(body, "\n"))
	var res SecurityTxt

	for _, line := range lines {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		rawName := line[:colon]
		// Field RFC 9116 harus menempel di kolom 0 tanpa spasi sebelum ':'.
		if strings.ContainsAny(rawName, " \t") {
			continue
		}
		name := strings.ToLower(rawName)
		val := strings.TrimSpace(line[colon+1:])
		if val == "" {
			continue
		}

		switch name {
		case "contact":
			if isValidSecurityContact(val) {
				res.Contacts = append(res.Contacts, val)
			}
		case "expires":
			exp, err := parseSecurityExpires(val)
			if err != nil {
				return SecurityTxt{Valid: false, Reason: "format expires tidak valid"}
			}
			res.Expires = exp
			res.HasExpires = true
			if !now.IsZero() && now.After(exp) {
				res.Expired = true
			}
		case "policy":
			if isValidHTTPSURI(val) {
				res.Policy = append(res.Policy, val)
			}
		case "canonical":
			if isValidHTTPSURI(val) {
				res.Canonical = append(res.Canonical, val)
			}
		}
	}

	if len(res.Contacts) == 0 {
		return SecurityTxt{Valid: false, Reason: "tidak ada field Contact valid"}
	}
	if !res.HasExpires {
		return SecurityTxt{Valid: false, Contacts: res.Contacts, Reason: "field Expires tidak ditemukan"}
	}
	res.Valid = true
	return res
}

func unwrapPGPClearsign(lines []string) []string {
	firstNonEmpty := -1
	for i, ln := range lines {
		if strings.TrimSpace(ln) != "" {
			firstNonEmpty = i
			break
		}
	}
	if firstNonEmpty < 0 || strings.TrimSpace(lines[firstNonEmpty]) != "-----BEGIN PGP SIGNED MESSAGE-----" {
		return lines
	}

	// Lewati header armored (mis. Hash: SHA512) sampai baris kosong pertama.
	bodyStart := -1
	for i := firstNonEmpty + 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "" {
			bodyStart = i + 1
			break
		}
	}
	if bodyStart < 0 {
		return nil
	}

	out := make([]string, 0, len(lines)-bodyStart)
	for i := bodyStart; i < len(lines); i++ {
		ln := lines[i]
		if strings.TrimSpace(ln) == "-----BEGIN PGP SIGNATURE-----" {
			break
		}
		// Hapus dash-escaping RFC 4880 ("- ").
		ln = strings.TrimPrefix(ln, "- ")
		out = append(out, ln)
	}
	return out
}

func isValidSecurityContact(val string) bool {
	lower := strings.ToLower(val)
	switch {
	case strings.HasPrefix(lower, "https://"):
		return isValidHTTPSURI(val)
	case strings.HasPrefix(lower, "mailto:"):
		return isValidMailtoURI(val)
	case strings.HasPrefix(lower, "tel:"):
		return isValidTelURI(val)
	default:
		return false
	}
}

func isValidHTTPSURI(val string) bool {
	u, err := url.Parse(val)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Scheme, "https") && u.Hostname() != ""
}

func isValidMailtoURI(val string) bool {
	rest := val[len("mailto:"):]
	if q := strings.IndexByte(rest, '?'); q >= 0 {
		rest = rest[:q]
	}
	if rest == "" || strings.ContainsAny(rest, " \t\r\n") {
		return false
	}
	at := strings.IndexByte(rest, '@')
	if at <= 0 || at != strings.LastIndexByte(rest, '@') || at == len(rest)-1 {
		return false
	}
	domain := rest[at+1:]
	return strings.Contains(domain, ".") && !strings.HasPrefix(domain, ".") && !strings.HasSuffix(domain, ".")
}

func isValidTelURI(val string) bool {
	rest := val[len("tel:"):]
	if rest == "" {
		return false
	}
	hasDigit := false
	for _, r := range rest {
		if unicode.IsDigit(r) {
			hasDigit = true
			continue
		}
		switch r {
		case '+', '-', '.', '(', ')', ';', '=', 'e', 'x', 't', 'E', 'X', 'T':
		default:
			return false
		}
	}
	return hasDigit
}

func parseSecurityExpires(val string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, val); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339Nano, val)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}
