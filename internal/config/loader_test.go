package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseRuntimeTOML_ValidProjectDiscoveryStyle(t *testing.T) {
	// Sertakan UTF-8 BOM, komentar inline, literal string, dan array multiline dengan trailing comma.
	raw := "\xEF\xBB\xBF" + `
# Konfigurasi contoh (disimpan di repo tertutup saat runtime)
[program]
name = "demo-prog" # slug aman
contact = 'https://example.org/security'

[scope]
file = "/dev/shm/scope.json"
allow_subdomains = false

[rate]
host_rps = 1
program_rps = 2.5
global_rps = 5.0
max_requests_program = 1_500
max_requests_run = 3_000

[http]
user_agent = "kuvelon-scout/0.1"
headers = [
  "X-Program: demo-prog", # penanda program
  'X-Research-Tag: passive#1',
]
timeout_seconds = 20
max_body_bytes = 1_048_576
max_decompressed_bytes = 4_194_304

[redact]
extra_denylist = ["x-internal-pin"]
`
	cfg, err := ParseRuntimeTOML([]byte(raw))
	if err != nil {
		t.Fatalf("TOML valid gagal di-parse: %v", err)
	}
	if cfg.Program.Name != "demo-prog" || cfg.Rate.HostRPS != 1.0 || cfg.Rate.MaxRequestsProgram != 1500 {
		t.Fatalf("nilai hasil decode salah: %+v", cfg)
	}
	if len(cfg.HTTP.Headers) != 2 || cfg.HTTP.Headers[1] != "X-Research-Tag: passive#1" {
		t.Fatalf("parsing array string dengan '#' gagal: %+v", cfg.HTTP.Headers)
	}
	if cfg.HTTP.FollowCookies || cfg.HTTP.InsecureTLS || !cfg.Robots.Respect {
		t.Fatalf("default aman berubah: cookies=%v tls=%v robots=%v", cfg.HTTP.FollowCookies, cfg.HTTP.InsecureTLS, cfg.Robots.Respect)
	}
	if len(cfg.Redact.HeaderAllowlist) == 0 || cfg.Redact.ExtraDenylist[0] != "x-internal-pin" {
		t.Fatalf("default/extra redact salah: %+v", cfg.Redact)
	}
	if !strings.Contains(cfg.EffectiveUserAgent(), "https://example.org/security") {
		t.Fatalf("contact tidak digabungkan ke User-Agent: %q", cfg.EffectiveUserAgent())
	}
}

func TestParseRuntimeTOML_StrictRejections(t *testing.T) {
	cases := []struct {
		name string
		toml string
		want error
	}{
		{
			name: "unknown_section",
			toml: "[program]\nname = \"ok\"\n[asing]\na = 1\n",
			want: ErrUnknownConfigKey,
		},
		{
			name: "unknown_key",
			toml: "[program]\nname = \"ok\"\nrahasia = \"x\"\n",
			want: ErrUnknownConfigKey,
		},
		{
			name: "duplicate_key",
			toml: "[program]\nname = \"ok\"\nname = \"dua\"\n",
			want: ErrDuplicateConfigKey,
		},
		{
			name: "duplicate_section",
			toml: "[program]\nname = \"ok\"\n[program]\ncontact = \"a\"\n",
			want: ErrDuplicateConfigKey,
		},
		{
			name: "leading_zero_int",
			toml: "[program]\nname = \"ok\"\n[rate]\nmax_requests_run = 0123\n",
			want: ErrTOMLSyntax,
		},
		{
			name: "float_nan",
			toml: "[program]\nname = \"ok\"\n[rate]\nhost_rps = nan\n",
			want: ErrTOMLSyntax,
		},
	}

	for _, tc := range cases {
		if _, err := ParseRuntimeTOML([]byte(tc.toml)); !errors.Is(err, tc.want) {
			t.Errorf("%s: diharapkan %v, dapat %v", tc.name, tc.want, err)
		}
	}
}

func TestParseRuntimeTOML_CapsAndSecretSafeErrors(t *testing.T) {
	if _, err := ParseRuntimeTOML([]byte("[program]\nname = \"ok\"\n[rate]\nhost_rps = 1.5\n")); err == nil {
		t.Fatal("host_rps > 1.0 wajib ditolak")
	}
	if _, err := ParseRuntimeTOML([]byte("[program]\nname = \"ok\"\n[rate]\nprogram_rps = 11\n")); err == nil {
		t.Fatal("program_rps > 10.0 wajib ditolak")
	}
	if _, err := ParseRuntimeTOML([]byte("[program]\nname = \"ok\"\n[rate]\nglobal_rps = 12\n")); err == nil {
		t.Fatal("global_rps > 10.0 wajib ditolak")
	}

	cred := "demo" + "secret99"
	proxyTOML := "[program]\nname = \"ok\"\n[http]\nproxy_url = \"socks5://" + "u" + ":" + cred + "@127.0.0.1:9050\"\n"
	_, err := ParseRuntimeTOML([]byte(proxyTOML))
	if err == nil {
		t.Fatal("socks5 proxy wajib ditolak")
	}
	if strings.Contains(err.Error(), cred) {
		t.Fatalf("kredensial proxy bocor ke pesan error: %v", err)
	}
}

func TestLoadRuntimeConfig_FileAndSizeCap(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "scout.toml")
	if err := os.WriteFile(good, []byte("[program]\nname = \"file-prog\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadRuntimeConfig(good)
	if err != nil || cfg.Program.Name != "file-prog" {
		t.Fatalf("LoadRuntimeConfig gagal: cfg=%+v err=%v", cfg, err)
	}

	big := filepath.Join(dir, "big.toml")
	if err := os.WriteFile(big, make([]byte, maxConfigFileBytes+10), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRuntimeConfig(big); !errors.Is(err, ErrConfigTooLarge) {
		t.Fatalf("file > 1 MiB seharusnya ditolak ErrConfigTooLarge, dapat %v", err)
	}
}
