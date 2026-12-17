package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseFlags_Validation(t *testing.T) {
	var errBuf bytes.Buffer

	vOpts, err := ParseFlags([]string{"-v"}, &errBuf)
	if err != nil || !vOpts.Version {
		t.Fatalf("flag -v gagal: opts=%+v err=%v", vOpts, err)
	}
	if _, err := ParseFlags([]string{"-t", "example.org"}, &errBuf); err == nil {
		t.Fatal("tanpa -config seharusnya ditolak fail-closed")
	}
	if _, err := ParseFlags([]string{"-config", "a.toml"}, &errBuf); err == nil {
		t.Fatal("tanpa -t/-l seharusnya ditolak")
	}
	if _, err := ParseFlags([]string{"-config", "a.toml", "-t", "example.org", "extra"}, &errBuf); err == nil {
		t.Fatal("argumen posisional liar seharusnya ditolak")
	}
	if _, err := ParseFlags([]string{"-config", "a.toml", "-t", "example.org", "-workers", "99"}, &errBuf); err == nil {
		t.Fatal("-workers > 32 seharusnya ditolak")
	}

	opts, err := ParseFlags([]string{
		"-config", "/dev/shm/scout.toml",
		"-t", "a.example,b.example",
		"-t", "c.example",
		"-workers", "2",
		"-silent",
	}, &errBuf)
	if err != nil {
		t.Fatalf("ParseFlags valid gagal: %v", err)
	}
	if len(opts.Targets) != 3 || opts.Workers != 2 || !opts.Silent || !opts.JSONL {
		t.Fatalf("hasil flag tidak sesuai: %+v", opts)
	}
}

func TestLoadTargets_NormalizeDedupAndComments(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "targets.txt")
	content := "\xEF\xBB\xBF# komentar\n\nEXAMPLE.ORG.\nhttps://user:pass@example.org/API#frag\nhttp://sub.example.org:8080/health\n[::1]:8443\n"
	if err := os.WriteFile(list, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := LoadTargets([]string{"example.org"}, list, 10)
	if err != nil {
		t.Fatalf("LoadTargets gagal: %v", err)
	}
	want := []string{
		"https://example.org",
		"https://example.org/API",
		"http://sub.example.org:8080/health",
		"https://[::1]:8443",
	}
	if len(got) != len(want) {
		t.Fatalf("jumlah target = %d (%v), diharapkan %d (%v)", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("idx %d: dapat %q, diharapkan %q", i, got[i], want[i])
		}
		if strings.Contains(got[i], "pass") || strings.Contains(got[i], "#frag") {
			t.Errorf("userinfo/fragment bocor: %q", got[i])
		}
	}

	if _, err := LoadTargets([]string{"ftp://example.org"}, "", 10); err == nil {
		t.Fatal("skema ftp seharusnya ditolak")
	}
	if _, err := LoadTargets([]string{"a.example", "b.example"}, "", 1); err == nil {
		t.Fatal("batas maxTargets seharusnya ditegakkan")
	}
}

func TestExitCodeFor(t *testing.T) {
	if ExitCodeFor(true, true, true) != ExitAborted {
		t.Fatal("killed harus ExitAborted")
	}
	if ExitCodeFor(false, true, true) != ExitFatal {
		t.Fatal("fatal harus ExitFatal")
	}
	if ExitCodeFor(false, false, true) != ExitPartial {
		t.Fatal("partial harus ExitPartial")
	}
	if ExitCodeFor(false, false, false) != ExitOK {
		t.Fatal("clean harus ExitOK")
	}
}
