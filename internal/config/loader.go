package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"
)

const maxConfigFileBytes = 1 << 20 // 1 MiB

var (
	// ErrConfigTooLarge dikembalikan saat file konfigurasi TOML melebihi 1 MiB.
	ErrConfigTooLarge = errors.New("file konfigurasi melebihi batas ukuran 1 MiB")
	// ErrTOMLSyntax dikembalikan saat sintaks TOML tidak valid.
	ErrTOMLSyntax = errors.New("sintaks TOML tidak valid")
	// ErrUnknownConfigKey dikembalikan saat ada tabel atau key di luar skema resmi.
	ErrUnknownConfigKey = errors.New("tabel/key konfigurasi tidak dikenal")
	// ErrDuplicateConfigKey dikembalikan saat tabel atau key didefinisikan ganda.
	ErrDuplicateConfigKey = errors.New("tabel/key konfigurasi duplikat")
)

var validTOMLSections = map[string]bool{
	"program":  true,
	"scope":    true,
	"rate":     true,
	"retry":    true,
	"breaker":  true,
	"http":     true,
	"robots":   true,
	"security": true,
	"redact":   true,
	"output":   true,
}

// LoadRuntimeConfig membaca file TOML eksternal (mis. dari repo privat / /dev/shm) secara strict.
func LoadRuntimeConfig(path string) (RuntimeConfig, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return RuntimeConfig{}, errors.New("path konfigurasi TOML kosong")
	}
	f, err := os.Open(path)
	if err != nil {
		return RuntimeConfig{}, fmt.Errorf("gagal membuka konfigurasi: %w", err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return RuntimeConfig{}, fmt.Errorf("gagal memeriksa file konfigurasi: %w", err)
	}
	if info.IsDir() {
		return RuntimeConfig{}, errors.New("path konfigurasi menunjuk ke direktori, bukan file")
	}
	if info.Size() > maxConfigFileBytes {
		return RuntimeConfig{}, ErrConfigTooLarge
	}

	data, err := io.ReadAll(io.LimitReader(f, maxConfigFileBytes+1))
	if err != nil {
		return RuntimeConfig{}, fmt.Errorf("gagal membaca konfigurasi: %w", err)
	}
	if len(data) > maxConfigFileBytes {
		return RuntimeConfig{}, ErrConfigTooLarge
	}
	return ParseRuntimeTOML(data)
}

// ParseRuntimeTOML mem-parse TOML strict pure-stdlib (tabel datar, skalar, array string multiline)
// tanpa pernah memantulkan nilai mentah di pesan error agar aman bila memuat kredensial/header privat.
func ParseRuntimeTOML(data []byte) (RuntimeConfig, error) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	if !utf8.Valid(data) {
		return RuntimeConfig{}, fmt.Errorf("%w: file harus UTF-8 valid", ErrTOMLSyntax)
	}
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(text, "\n")

	cfg := DefaultRuntimeConfig()
	seenSections := make(map[string]bool)
	seenKeys := make(map[string]bool)
	section := ""

	for i := 0; i < len(lines); i++ {
		lineNo := i + 1
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if strings.HasPrefix(line, "[") {
			if strings.HasPrefix(line, "[[") {
				return RuntimeConfig{}, fmt.Errorf("%w: array-of-tables tidak didukung pada baris %d", ErrTOMLSyntax, lineNo)
			}
			secName, rest, err := parseSectionHeader(line, lineNo)
			if err != nil {
				return RuntimeConfig{}, err
			}
			if rest != "" {
				return RuntimeConfig{}, fmt.Errorf("%w: teks berlebih setelah header tabel pada baris %d", ErrTOMLSyntax, lineNo)
			}
			if !validTOMLSections[secName] {
				return RuntimeConfig{}, fmt.Errorf("%w: tabel [%s] (baris %d)", ErrUnknownConfigKey, secName, lineNo)
			}
			if seenSections[secName] {
				return RuntimeConfig{}, fmt.Errorf("%w: tabel [%s] (baris %d)", ErrDuplicateConfigKey, secName, lineNo)
			}
			seenSections[secName] = true
			section = secName
			continue
		}

		if section == "" {
			return RuntimeConfig{}, fmt.Errorf("%w: key harus berada di dalam tabel [section] (baris %d)", ErrTOMLSyntax, lineNo)
		}

		key, rawVal, ok := strings.Cut(line, "=")
		if !ok {
			return RuntimeConfig{}, fmt.Errorf("%w: pasangan key = value tidak valid pada baris %d", ErrTOMLSyntax, lineNo)
		}
		key = strings.TrimSpace(key)
		if !isBareTOMLKey(key) {
			return RuntimeConfig{}, fmt.Errorf("%w: nama key tidak valid pada baris %d", ErrTOMLSyntax, lineNo)
		}
		fullKey := section + "." + key
		if seenKeys[fullKey] {
			return RuntimeConfig{}, fmt.Errorf("%w: %s (baris %d)", ErrDuplicateConfigKey, fullKey, lineNo)
		}
		seenKeys[fullKey] = true

		valTrim := strings.TrimLeft(rawVal, " \t")
		if strings.HasPrefix(valTrim, "[") {
			arr, endIdx, err := parseStringArray(lines, i, valTrim)
			if err != nil {
				return RuntimeConfig{}, fmt.Errorf("%w: %s pada baris %d (%v)", ErrTOMLSyntax, fullKey, lineNo, err)
			}
			i = endIdx
			if err := assignStringSlice(&cfg, fullKey, arr); err != nil {
				return RuntimeConfig{}, err
			}
			continue
		}

		if err := assignScalar(&cfg, fullKey, valTrim, lineNo); err != nil {
			return RuntimeConfig{}, err
		}
	}

	if err := cfg.Validate(); err != nil {
		return RuntimeConfig{}, err
	}
	return cfg, nil
}

func isBareTOMLKey(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func parseSectionHeader(line string, lineNo int) (string, string, error) {
	end := strings.IndexByte(line, ']')
	if end < 0 {
		return "", "", fmt.Errorf("%w: ']' penutup tabel hilang pada baris %d", ErrTOMLSyntax, lineNo)
	}
	name := strings.TrimSpace(line[1:end])
	if !isBareTOMLKey(name) {
		return "", "", fmt.Errorf("%w: nama tabel tidak valid pada baris %d", ErrTOMLSyntax, lineNo)
	}
	rest := strings.TrimSpace(line[end+1:])
	if strings.HasPrefix(rest, "#") {
		rest = ""
	}
	return name, rest, nil
}

func stripTrailingComment(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "#") {
		return ""
	}
	return s
}

func parseQuotedToken(s string, pos int) (string, int, error) {
	if pos >= len(s) {
		return "", pos, errors.New("string tidak ditemukan")
	}
	quote := s[pos]
	if quote == '\'' {
		var b strings.Builder
		i := pos + 1
		for i < len(s) {
			c := s[i]
			if c == '\'' {
				return b.String(), i + 1, nil
			}
			if (c < 0x20 && c != '\t') || c == 0x7f {
				return "", i, errors.New("karakter kontrol tidak diizinkan di string literal")
			}
			b.WriteByte(c)
			i++
		}
		return "", pos, errors.New("string literal tidak ditutup")
	}
	if quote != '"' {
		return "", pos, errors.New("nilai harus berupa string ber-tanda kutip")
	}

	var b strings.Builder
	i := pos + 1
	for i < len(s) {
		c := s[i]
		if c == '"' {
			return b.String(), i + 1, nil
		}
		if (c < 0x20 && c != '\t') || c == 0x7f {
			return "", i, errors.New("karakter kontrol tidak diizinkan di string")
		}
		if c != '\\' {
			b.WriteByte(c)
			i++
			continue
		}
		if i+1 >= len(s) {
			return "", i, errors.New("escape sequence terpotong")
		}
		esc := s[i+1]
		switch esc {
		case 'b':
			b.WriteByte('\b')
			i += 2
		case 't':
			b.WriteByte('\t')
			i += 2
		case 'n':
			b.WriteByte('\n')
			i += 2
		case 'f':
			b.WriteByte('\f')
			i += 2
		case 'r':
			b.WriteByte('\r')
			i += 2
		case '"':
			b.WriteByte('"')
			i += 2
		case '\\':
			b.WriteByte('\\')
			i += 2
		case 'u', 'U':
			width := 4
			if esc == 'U' {
				width = 8
			}
			if i+2+width > len(s) {
				return "", i, errors.New("escape unicode terpotong")
			}
			cp, err := strconv.ParseUint(s[i+2:i+2+width], 16, 32)
			if err != nil || !utf8.ValidRune(rune(cp)) {
				return "", i, errors.New("escape unicode tidak valid")
			}
			b.WriteRune(rune(cp))
			i += 2 + width
		default:
			return "", i, errors.New("escape sequence tidak dikenal")
		}
	}
	return "", pos, errors.New("string tidak ditutup")
}

func parseStringArray(lines []string, startIdx int, firstRest string) ([]string, int, error) {
	items := make([]string, 0)
	lineIdx := startIdx
	cur := firstRest[1:] // lewati '[' pembuka
	expectItem := true
	sawItem := false

	for {
		cur = strings.TrimLeft(cur, " \t")
		if cur == "" || strings.HasPrefix(cur, "#") {
			lineIdx++
			if lineIdx >= len(lines) {
				return nil, lineIdx, errors.New("array tidak ditutup ']'")
			}
			cur = lines[lineIdx]
			continue
		}

		if cur[0] == ']' {
			tail := stripTrailingComment(cur[1:])
			if tail != "" {
				return nil, lineIdx, errors.New("teks berlebih setelah ']'")
			}
			return items, lineIdx, nil
		}

		if cur[0] == ',' {
			if expectItem || !sawItem {
				return nil, lineIdx, errors.New("koma tidak terduga di array")
			}
			cur = cur[1:]
			expectItem = true
			continue
		}

		if !expectItem {
			return nil, lineIdx, errors.New("koma pemisah elemen array hilang")
		}

		val, next, err := parseQuotedToken(cur, 0)
		if err != nil {
			return nil, lineIdx, err
		}
		items = append(items, val)
		cur = cur[next:]
		expectItem = false
		sawItem = true
	}
}

func parseScalarValue(raw string) (string, error) {
	raw = strings.TrimLeft(raw, " \t")
	if raw == "" || strings.HasPrefix(raw, "#") {
		return "", errors.New("nilai kosong")
	}
	if raw[0] == '"' || raw[0] == '\'' {
		val, next, err := parseQuotedToken(raw, 0)
		if err != nil {
			return "", err
		}
		if stripTrailingComment(raw[next:]) != "" {
			return "", errors.New("teks berlebih setelah string")
		}
		return val, nil
	}
	if idx := strings.IndexByte(raw, '#'); idx >= 0 {
		raw = raw[:idx]
	}
	return strings.TrimSpace(raw), nil
}

func cleanTOMLNumber(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("angka kosong")
	}
	s := raw
	if s[0] == '+' || s[0] == '-' {
		s = s[1:]
	}
	if s == "" || s[0] == '_' || s[len(s)-1] == '_' || strings.Contains(s, "__") {
		return "", errors.New("format underscore angka tidak valid")
	}
	// Tolak underscore berdampingan dengan titik desimal atau eksponen.
	if strings.Contains(s, "._") || strings.Contains(s, "_.") ||
		strings.Contains(s, "e_") || strings.Contains(s, "_e") ||
		strings.Contains(s, "E_") || strings.Contains(s, "_E") {
		return "", errors.New("posisi underscore angka tidak valid")
	}
	return strings.ReplaceAll(raw, "_", ""), nil
}

func parseTOMLInt(raw string) (int, error) {
	clean, err := cleanTOMLNumber(raw)
	if err != nil {
		return 0, err
	}
	digits := clean
	if digits[0] == '+' || digits[0] == '-' {
		digits = digits[1:]
	}
	if digits == "" || (len(digits) > 1 && digits[0] == '0') {
		return 0, errors.New("integer tidak valid")
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, errors.New("harus berupa integer bulat")
		}
	}
	n, err := strconv.ParseInt(clean, 10, 64)
	if err != nil || int64(int(n)) != n {
		return 0, errors.New("integer di luar jangkauan")
	}
	return int(n), nil
}

func parseTOMLFloat(raw string) (float64, error) {
	clean, err := cleanTOMLNumber(raw)
	if err != nil {
		return 0, err
	}
	lower := strings.ToLower(clean)
	if strings.Contains(lower, "inf") || strings.Contains(lower, "nan") {
		return 0, errors.New("inf/nan tidak diizinkan")
	}
	check := lower
	if check[0] == '+' || check[0] == '-' {
		check = check[1:]
	}
	if strings.HasPrefix(check, ".") || strings.HasSuffix(check, ".") || strings.Contains(check, ".e") {
		return 0, errors.New("format float tidak valid")
	}
	f, err := strconv.ParseFloat(clean, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, errors.New("float tidak valid")
	}
	return f, nil
}

func parseTOMLBool(raw string) (bool, error) {
	switch raw {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, errors.New("nilai harus true atau false")
	}
}

func assignStringSlice(cfg *RuntimeConfig, fullKey string, vals []string) error {
	switch fullKey {
	case "http.headers":
		cfg.HTTP.Headers = vals
	case "redact.header_allowlist":
		cfg.Redact.HeaderAllowlist = vals
	case "redact.query_allowlist":
		cfg.Redact.QueryAllowlist = vals
	case "redact.extra_denylist":
		cfg.Redact.ExtraDenylist = vals
	default:
		return fmt.Errorf("%w: %s (bukan field array string)", ErrUnknownConfigKey, fullKey)
	}
	return nil
}

func assignScalar(cfg *RuntimeConfig, fullKey, rawVal string, lineNo int) error {
	val, err := parseScalarValue(rawVal)
	if err != nil {
		return fmt.Errorf("%w: %s pada baris %d (%v)", ErrTOMLSyntax, fullKey, lineNo, err)
	}
	isQuoted := strings.HasPrefix(strings.TrimLeft(rawVal, " \t"), "\"") || strings.HasPrefix(strings.TrimLeft(rawVal, " \t"), "'")

	str := func(dst *string) error {
		if !isQuoted {
			return fmt.Errorf("%w: %s harus berupa string ber-tanda kutip (baris %d)", ErrTOMLSyntax, fullKey, lineNo)
		}
		*dst = val
		return nil
	}
	bl := func(dst *bool) error {
		if isQuoted {
			return fmt.Errorf("%w: %s harus berupa boolean tanpa tanda kutip (baris %d)", ErrTOMLSyntax, fullKey, lineNo)
		}
		b, e := parseTOMLBool(val)
		if e != nil {
			return fmt.Errorf("%w: %s baris %d (%v)", ErrTOMLSyntax, fullKey, lineNo, e)
		}
		*dst = b
		return nil
	}
	in := func(dst *int) error {
		if isQuoted {
			return fmt.Errorf("%w: %s harus berupa integer tanpa tanda kutip (baris %d)", ErrTOMLSyntax, fullKey, lineNo)
		}
		n, e := parseTOMLInt(val)
		if e != nil {
			return fmt.Errorf("%w: %s baris %d (%v)", ErrTOMLSyntax, fullKey, lineNo, e)
		}
		*dst = n
		return nil
	}
	fl := func(dst *float64) error {
		if isQuoted {
			return fmt.Errorf("%w: %s harus berupa angka tanpa tanda kutip (baris %d)", ErrTOMLSyntax, fullKey, lineNo)
		}
		f, e := parseTOMLFloat(val)
		if e != nil {
			return fmt.Errorf("%w: %s baris %d (%v)", ErrTOMLSyntax, fullKey, lineNo, e)
		}
		*dst = f
		return nil
	}

	switch fullKey {
	case "program.name":
		return str(&cfg.Program.Name)
	case "program.contact":
		return str(&cfg.Program.Contact)
	case "scope.file":
		return str(&cfg.Scope.File)
	case "scope.allow_subdomains":
		return bl(&cfg.Scope.AllowSubdomains)
	case "scope.strict_signature":
		return bl(&cfg.Scope.StrictSignature)
	case "rate.host_rps":
		return fl(&cfg.Rate.HostRPS)
	case "rate.program_rps":
		return fl(&cfg.Rate.ProgramRPS)
	case "rate.global_rps":
		return fl(&cfg.Rate.GlobalRPS)
	case "rate.max_requests_program":
		return in(&cfg.Rate.MaxRequestsProgram)
	case "rate.max_requests_run":
		return in(&cfg.Rate.MaxRequestsRun)
	case "retry.max_retries":
		return in(&cfg.Retry.MaxRetries)
	case "retry.base_delay_ms":
		return in(&cfg.Retry.BaseDelayMS)
	case "retry.max_delay_ms":
		return in(&cfg.Retry.MaxDelayMS)
	case "retry.respect_retry_after":
		return bl(&cfg.Retry.RespectRetryAfter)
	case "retry.max_retry_after_s":
		return in(&cfg.Retry.MaxRetryAfterS)
	case "breaker.error_threshold":
		return in(&cfg.Breaker.ErrorThreshold)
	case "breaker.cooldown_seconds":
		return in(&cfg.Breaker.CooldownSeconds)
	case "breaker.half_open_max_probes":
		return in(&cfg.Breaker.HalfOpenMaxProbes)
	case "breaker.kill_switch_file":
		return str(&cfg.Breaker.KillSwitchFile)
	case "http.user_agent":
		return str(&cfg.HTTP.UserAgent)
	case "http.timeout_seconds":
		return in(&cfg.HTTP.TimeoutSeconds)
	case "http.max_redirects":
		return in(&cfg.HTTP.MaxRedirects)
	case "http.max_body_bytes":
		return in(&cfg.HTTP.MaxBodyBytes)
	case "http.max_decompressed_bytes":
		return in(&cfg.HTTP.MaxDecompressedBytes)
	case "http.follow_cookies":
		return bl(&cfg.HTTP.FollowCookies)
	case "http.proxy_url":
		return str(&cfg.HTTP.ProxyURL)
	case "http.insecure_tls":
		return bl(&cfg.HTTP.InsecureTLS)
	case "robots.respect":
		return bl(&cfg.Robots.Respect)
	case "robots.cache_ttl_seconds":
		return in(&cfg.Robots.CacheTTLSeconds)
	case "robots.max_entries":
		return in(&cfg.Robots.MaxEntries)
	case "security.fetch_security_txt":
		return bl(&cfg.Security.FetchSecurityTxt)
	case "security.fetch_favicon":
		return bl(&cfg.Security.FetchFavicon)
	case "security.detect_waf":
		return bl(&cfg.Security.DetectWAF)
	case "output.jsonl":
		return bl(&cfg.Output.JSONL)
	case "output.silent":
		return bl(&cfg.Output.Silent)
	case "output.file":
		return str(&cfg.Output.File)
	case "output.health_file":
		return str(&cfg.Output.HealthFile)
	case "output.flush_interval_ms":
		return in(&cfg.Output.FlushIntervalMS)
	default:
		return fmt.Errorf("%w: %s (baris %d)", ErrUnknownConfigKey, fullKey, lineNo)
	}
}
