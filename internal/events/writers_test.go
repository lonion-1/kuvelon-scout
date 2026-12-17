package events

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestClassifyError_SymbolicAndSafe(t *testing.T) {
	if got := ClassifyError(nil); got != ErrCodeNone {
		t.Fatalf("nil error seharusnya ErrCodeNone, dapat %q", got)
	}
	if got := ClassifyError(context.Canceled); got != ErrCodeCanceled {
		t.Fatalf("canceled salah: %q", got)
	}
	if got := ClassifyError(context.DeadlineExceeded); got != ErrCodeTimeout {
		t.Fatalf("timeout salah: %q", got)
	}
	if got := ClassifyError(&net.DNSError{Name: "secret.internal"}); got != ErrCodeDNS {
		t.Fatalf("DNS error salah: %q", got)
	}
	if got := ClassifyError(x509.UnknownAuthorityError{}); got != ErrCodeTLS {
		t.Fatalf("TLS error salah: %q", got)
	}
	raw := errors.New("dial https://secret-target.internal/token=abc failed")
	if got := ClassifyError(raw); got != ErrCodeUnknown || strings.Contains(got, "secret") {
		t.Fatalf("pesan mentah tidak boleh bocor: %q", got)
	}
	if !IsValidErrorCode(ErrCodeBlockedScope) || IsValidErrorCode("https://bad") {
		t.Fatal("IsValidErrorCode tidak sesuai")
	}
}

func TestStdoutWriter_ConcurrentAndSingleLine(t *testing.T) {
	var buf bytes.Buffer
	sw := NewStdoutWriter(&buf, nil)

	if err := sw.WriteRawJSONL([]byte("{\"a\":1}\n{\"b\":2}")); !errors.Is(err, ErrInvalidJSONL) {
		t.Fatalf("baris ganda seharusnya ditolak ErrInvalidJSONL, dapat %v", err)
	}
	if err := sw.WriteRawJSONL([]byte("not-json")); !errors.Is(err, ErrInvalidJSONL) {
		t.Fatalf("JSON rusak seharusnya ditolak ErrInvalidJSONL, dapat %v", err)
	}

	var wg sync.WaitGroup
	const n = 40
	wg.Add(n)
	for i := range n {
		go func() {
			defer wg.Done()
			_ = sw.WriteJSON(map[string]any{"i": i, "msg": "line1\nline2"})
		}()
	}
	wg.Wait()

	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) != n {
		t.Fatalf("diharapkan %d baris JSONL, dapat %d", n, len(lines))
	}
	for _, ln := range lines {
		if !json.Valid([]byte(ln)) {
			t.Fatalf("baris JSONL rusak: %q", ln)
		}
	}
	if err := sw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := sw.WriteJSON(map[string]int{"x": 1}); !errors.Is(err, ErrWriterClosed) {
		t.Fatalf("Write setelah Close seharusnya ErrWriterClosed, dapat %v", err)
	}
}

func TestFileWriter_AppendSyncAndMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "events.jsonl")
	fw, err := NewFileWriter(path, 50*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := fw.WriteJSON(map[string]string{"host": "a.example"}); err != nil {
		t.Fatal(err)
	}
	if err := fw.WriteJSON(map[string]string{"host": "b.example"}); err != nil {
		t.Fatal(err)
	}
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("diharapkan 2 baris, dapat %d", len(lines))
	}
	if st, err := os.Stat(path); err == nil {
		if perm := st.Mode().Perm(); perm&0o077 != 0 {
			t.Fatalf("file output seharusnya privat 0600, dapat %o", perm)
		}
	}
}
