package health

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// ManifestSchemaVersion adalah versi kontrak health-manifest.v1.
	ManifestSchemaVersion = 1

	StatusOK       = "ok"
	StatusDegraded = "degraded"
	StatusFailed   = "failed"
	StatusAborted  = "aborted"
)

var validStatuses = map[string]bool{
	StatusOK:       true,
	StatusDegraded: true,
	StatusFailed:   true,
	StatusAborted:  true,
}

// Allowlist kode error simbolik agar pesan error mentah (raw URL/host) tidak pernah bocor ke manifest publik.
var allowedErrorCodes = map[string]bool{
	"":               true,
	"none":           true,
	"config_invalid": true,
	"scope_invalid":  true,
	"breaker_open":   true,
	"ctx_cancelled":  true,
	"io_error":       true,
	"partial_errors": true,
	"unknown_error":  true,
}

// Manifest menyimpan ringkasan kesehatan run publik tanpa host, URL, maupun nama program.
type Manifest struct {
	SchemaVersion int       `json:"schema_version"`
	RunID         string    `json:"run_id"`
	Tool          string    `json:"tool"`
	ToolVersion   string    `json:"tool_version"`
	StartedAt     time.Time `json:"started_at"`
	FinishedAt    time.Time `json:"finished_at"`
	DurationMS    int64     `json:"duration_ms"`
	Status        string    `json:"status"`
	ExitCode      int       `json:"exit_code"`
	Killed        bool      `json:"killed"`
	ErrorCode     string    `json:"error_code,omitempty"`
	Counts        Counts    `json:"counts"`
}

// ManifestInput menampung parameter pembentuk Manifest.
type ManifestInput struct {
	RunID       string
	Tool        string
	ToolVersion string
	StartedAt   time.Time
	FinishedAt  time.Time
	Status      string
	ExitCode    int
	Killed      bool
	ErrorCode   string
	Counts      Counts
}

// SanitizeErrorCode memetakan error_code bebas ke allowlist aman (fail-closed -> unknown_error).
func SanitizeErrorCode(code string) string {
	norm := strings.ToLower(strings.TrimSpace(code))
	if allowedErrorCodes[norm] {
		return norm
	}
	return "unknown_error"
}

// BuildManifest membentuk Manifest deterministik yang aman dipublikasikan.
func BuildManifest(in ManifestInput) Manifest {
	start := in.StartedAt.UTC()
	finish := in.FinishedAt.UTC()
	dur := finish.Sub(start).Milliseconds()
	if dur < 0 {
		dur = 0
	}

	status := strings.ToLower(strings.TrimSpace(in.Status))
	if status == "" {
		status = deriveStatus(in.ExitCode, in.Killed, in.Counts)
	}

	return Manifest{
		SchemaVersion: ManifestSchemaVersion,
		RunID:         strings.TrimSpace(in.RunID),
		Tool:          strings.TrimSpace(in.Tool),
		ToolVersion:   strings.TrimSpace(in.ToolVersion),
		StartedAt:     start,
		FinishedAt:    finish,
		DurationMS:    dur,
		Status:        status,
		ExitCode:      in.ExitCode,
		Killed:        in.Killed,
		ErrorCode:     SanitizeErrorCode(in.ErrorCode),
		Counts:        in.Counts,
	}
}

func deriveStatus(exitCode int, killed bool, c Counts) string {
	if killed {
		return StatusAborted
	}
	if exitCode != 0 {
		return StatusFailed
	}
	if c.EventsDropped > 0 ||
		c.BreakerTrips > 0 ||
		c.Requests429 > 0 ||
		c.Requests5xx > 0 ||
		c.RequestsTimeout > 0 ||
		c.RequestsError > 0 ||
		c.WAFChallenges > 0 {
		return StatusDegraded
	}
	return StatusOK
}

// Validate memeriksa invariant kontrak health-manifest.v1.
func (m Manifest) Validate() error {
	if m.SchemaVersion != ManifestSchemaVersion {
		return errors.New("schema_version manifest harus 1")
	}
	if strings.TrimSpace(m.RunID) == "" || strings.TrimSpace(m.Tool) == "" {
		return errors.New("run_id dan tool pada manifest wajib diisi")
	}
	if !validStatuses[m.Status] {
		return errors.New("status manifest tidak dikenal")
	}
	if m.DurationMS < 0 {
		return errors.New("duration_ms tidak boleh negatif")
	}
	if !allowedErrorCodes[m.ErrorCode] {
		return errors.New("error_code manifest tidak ada di allowlist aman")
	}
	if m.Counts.hasNegative() {
		return errors.New("counter manifest tidak boleh negatif")
	}
	return nil
}

// WriteAtomic menulis Manifest secara atomik (temp file + fsync + rename) agar tetap utuh saat crash.
func WriteAtomic(path string, m Manifest) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return errors.New("path health manifest kosong")
	}
	if err := m.Validate(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".health-manifest-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
