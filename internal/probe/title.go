package probe

import (
	"html"
	"strings"
	"unicode/utf8"
)

const (
	// DefaultMaxTitleLen adalah batas panjang karakter title hasil normalisasi.
	DefaultMaxTitleLen = 256
	// maxTitleScanBytes membatasi area body HTML yang dipindai agar tetap ringan.
	maxTitleScanBytes = 256 * 1024
)

// Title mengekstrak dan menormalkan tag <title> dengan batas DefaultMaxTitleLen.
func Title(body string) string {
	return ExtractTitle(body, DefaultMaxTitleLen)
}

// ExtractTitle memindai HTML secara aman: mendukung atribut pada <title ...>,
// mengabaikan komentar HTML serta blok <script>, <style>, dan <svg>,
// mendekode HTML entities, merapikan spasi, dan memotong sesuai batas rune.
func ExtractTitle(body string, maxLen int) string {
	if len(body) > maxTitleScanBytes {
		body = body[:maxTitleScanBytes]
	}
	lower := strings.ToLower(body)

	i := 0
	for i < len(lower) {
		lt := strings.IndexByte(lower[i:], '<')
		if lt < 0 {
			break
		}
		pos := i + lt

		if strings.HasPrefix(lower[pos:], "<!--") {
			end := strings.Index(lower[pos+4:], "-->")
			if end < 0 {
				break
			}
			i = pos + 4 + end + 3
			continue
		}

		if tagMatches(lower, pos, "script") {
			i = skipRawBlock(body, lower, pos+len("<script"), "script")
			continue
		}
		if tagMatches(lower, pos, "style") {
			i = skipRawBlock(body, lower, pos+len("<style"), "style")
			continue
		}
		if tagMatches(lower, pos, "svg") {
			i = skipRawBlock(body, lower, pos+len("<svg"), "svg")
			continue
		}

		if tagMatches(lower, pos, "title") {
			openEnd := findOpenTagEnd(body, pos+len("<title"))
			if openEnd < 0 {
				break
			}
			// Abaikan tag self-closing seperti <title/>.
			if body[openEnd-1] == '/' {
				i = openEnd + 1
				continue
			}
			contentStart := openEnd + 1
			closeStart, _ := findClosingTag(lower, contentStart, "title")
			if closeStart < 0 {
				break
			}
			rawTitle := body[contentStart:closeStart]
			decoded := html.UnescapeString(rawTitle)
			cleaned := strings.Join(strings.Fields(decoded), " ")
			if maxLen > 0 && utf8.RuneCountInString(cleaned) > maxLen {
				runes := []rune(cleaned)
				cleaned = string(runes[:maxLen])
			}
			return cleaned
		}

		i = pos + 1
	}
	return ""
}

func tagMatches(lower string, pos int, name string) bool {
	if pos+1+len(name) > len(lower) || lower[pos] != '<' {
		return false
	}
	if !strings.HasPrefix(lower[pos+1:], name) {
		return false
	}
	nextIdx := pos + 1 + len(name)
	if nextIdx >= len(lower) {
		return true
	}
	return isTagBoundary(lower[nextIdx])
}

func isTagBoundary(ch byte) bool {
	switch ch {
	case '>', '/', ' ', '\t', '\n', '\r', '\f':
		return true
	default:
		return false
	}
}

func findOpenTagEnd(body string, start int) int {
	var quote byte
	for j := start; j < len(body); j++ {
		ch := body[j]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if ch == '>' {
			return j
		}
	}
	return -1
}

func skipRawBlock(body, lower string, start int, name string) int {
	openEnd := findOpenTagEnd(body, start)
	if openEnd < 0 {
		return len(lower)
	}
	if body[openEnd-1] == '/' {
		return openEnd + 1
	}
	_, closeEnd := findClosingTag(lower, openEnd+1, name)
	if closeEnd < 0 {
		return len(lower)
	}
	return closeEnd
}

func findClosingTag(lower string, start int, name string) (int, int) {
	needle := "</" + name
	i := start
	for i < len(lower) {
		idx := strings.Index(lower[i:], needle)
		if idx < 0 {
			return -1, -1
		}
		pos := i + idx
		after := pos + len(needle)
		if after < len(lower) && !isTagBoundary(lower[after]) {
			i = pos + 1
			continue
		}
		end := strings.IndexByte(lower[after:], '>')
		if end < 0 {
			return pos, len(lower)
		}
		return pos, after + end + 1
	}
	return -1, -1
}
