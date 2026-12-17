package cli

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

const (
	// DefaultWorkers adalah jumlah worker target paralel (concurrency per-host tetap 1).
	DefaultWorkers    = 4
	MaxWorkers        = 32
	DefaultMaxTargets = 50000
	maxTargetLineLen  = 4096
)

type stringListFlag []string

func (s *stringListFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringListFlag) Set(val string) error {
	for _, part := range strings.Split(val, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			*s = append(*s, trimmed)
		}
	}
	return nil
}

// Options menampung hasil parsing flag CLI bergaya ProjectDiscovery.
type Options struct {
	Targets    []string
	ListFile   string
	OutputFile string
	JSONL      bool
	Silent     bool
	ConfigFile string
	ScopeFile  string
	HealthFile string
	Workers    int
	Version    bool
}

// ParseFlags mem-parse argumen CLI secara fail-closed (menolak argumen posisional liar dan -config kosong).
func ParseFlags(args []string, stderr io.Writer) (Options, error) {
	if stderr == nil {
		stderr = os.Stderr
	}
	fs := flag.NewFlagSet("kuvelon-scout", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var opts Options
	var targets stringListFlag

	fs.Var(&targets, "t", "target host/URL (bisa diulang atau dipisah koma)")
	fs.StringVar(&opts.ListFile, "l", "", "path file daftar target (satu per baris, '#' komentar)")
	fs.StringVar(&opts.OutputFile, "o", "", "path file output JSONL append-only (opsional)")
	fs.BoolVar(&opts.JSONL, "jsonl", true, "tulis output JSONL satu baris ke stdout")
	fs.BoolVar(&opts.Silent, "silent", false, "sembunyikan banner dan log status di stderr")
	fs.StringVar(&opts.ConfigFile, "config", "", "path file konfigurasi TOML eksternal (repo tertutup)")
	fs.StringVar(&opts.ScopeFile, "scope", "", "override path file scope dari TOML (opsional)")
	fs.StringVar(&opts.HealthFile, "health", "", "override path file health-manifest.v1 (opsional)")
	fs.IntVar(&opts.Workers, "workers", DefaultWorkers, "jumlah worker target paralel (1..32; per-host tetap 1)")
	fs.BoolVar(&opts.Version, "v", false, "tampilkan versi kuvelon-scout lalu keluar")

	if err := fs.Parse(args); err != nil {
		return Options{}, err
	}
	opts.Targets = []string(targets)
	opts.ListFile = strings.TrimSpace(opts.ListFile)
	opts.OutputFile = strings.TrimSpace(opts.OutputFile)
	opts.ConfigFile = strings.TrimSpace(opts.ConfigFile)
	opts.ScopeFile = strings.TrimSpace(opts.ScopeFile)
	opts.HealthFile = strings.TrimSpace(opts.HealthFile)

	if opts.Version {
		return opts, nil
	}
	if fs.NArg() > 0 {
		return Options{}, fmt.Errorf("argumen posisional tidak dikenal (%d argumen); gunakan -t atau -l", fs.NArg())
	}
	if opts.ConfigFile == "" {
		return Options{}, errors.New("flag -config wajib diisi (simpan file TOML di repo tertutup)")
	}
	if len(opts.Targets) == 0 && opts.ListFile == "" {
		return Options{}, errors.New("minimal satu target wajib diberikan lewat -t atau -l")
	}
	if opts.Workers < 1 || opts.Workers > MaxWorkers {
		return Options{}, fmt.Errorf("flag -workers harus di antara 1..%d", MaxWorkers)
	}
	return opts, nil
}

// NormalizeTarget memvalidasi dan menormalisasi host/URL target (bare host -> https://, buang userinfo & fragment).
func NormalizeTarget(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > maxTargetLineLen {
		return "", errors.New("target kosong atau terlalu panjang")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f {
			return "", errors.New("target mengandung spasi atau karakter kontrol")
		}
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}

	u, err := url.Parse(s)
	if err != nil {
		return "", errors.New("format URL target tidak valid")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", errors.New("skema target harus http atau https")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return "", errors.New("hostname target kosong")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", errors.New("port target tidak valid")
		}
		u.Host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	} else {
		u.Host = host
	}
	u.Scheme = scheme
	u.User = nil
	u.Fragment = ""
	u.RawFragment = ""
	return u.String(), nil
}

// LoadTargets menggabungkan target dari -t dan -l, menormalisasi, dan melakukan dedup stabil.
func LoadTargets(inline []string, listFile string, maxTargets int) ([]string, error) {
	if maxTargets < 1 {
		maxTargets = DefaultMaxTargets
	}
	seen := make(map[string]bool)
	out := make([]string, 0, len(inline))

	addOne := func(raw string, lineNo int) error {
		norm, err := NormalizeTarget(raw)
		if err != nil {
			if lineNo > 0 {
				return fmt.Errorf("baris %d pada daftar target tidak valid: %w", lineNo, err)
			}
			return fmt.Errorf("target -t tidak valid: %w", err)
		}
		if seen[norm] {
			return nil
		}
		if len(out) >= maxTargets {
			return fmt.Errorf("jumlah target melebihi batas maksimum %d", maxTargets)
		}
		seen[norm] = true
		out = append(out, norm)
		return nil
	}

	for _, t := range inline {
		if err := addOne(t, 0); err != nil {
			return nil, err
		}
	}

	if listFile != "" {
		f, err := os.Open(listFile)
		if err != nil {
			return nil, fmt.Errorf("gagal membuka daftar target: %w", err)
		}
		defer func() { _ = f.Close() }()

		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 4096), maxTargetLineLen*2)
		lineNo := 0
		for sc.Scan() {
			lineNo++
			b := sc.Bytes()
			if lineNo == 1 {
				b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
			}
			line := strings.TrimSpace(string(b))
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if err := addOne(line, lineNo); err != nil {
				return nil, err
			}
		}
		if err := sc.Err(); err != nil {
			return nil, fmt.Errorf("gagal membaca daftar target: %w", err)
		}
	}

	if len(out) == 0 {
		return nil, errors.New("tidak ada target valid yang ditemukan")
	}
	return out, nil
}
