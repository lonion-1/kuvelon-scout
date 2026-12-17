package events

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync"
)

var (
	// ErrWriterClosed dikembalikan saat menulis ke writer yang sudah ditutup.
	ErrWriterClosed = errors.New("event writer sudah ditutup")
	// ErrInvalidJSONL dikembalikan saat payload bukan JSON satu baris yang valid.
	ErrInvalidJSONL = errors.New("baris JSONL tidak valid")
)

// StdoutWriter menulis event JSONL satu baris secara thread-safe dengan mutex tunggal.
type StdoutWriter struct {
	mu       sync.Mutex
	w        io.Writer
	validate func(any) error
	closed   bool
	written  int64
}

// NewStdoutWriter membangun writer JSONL ke w (default os.Stdout bila nil).
func NewStdoutWriter(w io.Writer, validate func(any) error) *StdoutWriter {
	if w == nil {
		w = os.Stdout
	}
	return &StdoutWriter{
		w:        w,
		validate: validate,
	}
}

// WriteJSON memvalidasi (bila hook tersedia), mem-marshal ke satu baris JSON, lalu menulis + newline.
func (s *StdoutWriter) WriteJSON(v any) error {
	if s.validate != nil {
		if err := s.validate(v); err != nil {
			return err
		}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.WriteRawJSONL(b)
}

// WriteRawJSONL memastikan payload adalah satu baris JSON valid tanpa CR/LF mentah.
func (s *StdoutWriter) WriteRawJSONL(line []byte) error {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 || bytes.ContainsAny(trimmed, "\r\n") || !json.Valid(trimmed) {
		return ErrInvalidJSONL
	}

	buf := make([]byte, len(trimmed)+1)
	copy(buf, trimmed)
	buf[len(trimmed)] = '\n'

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrWriterClosed
	}
	n, err := s.w.Write(buf)
	s.written += int64(n)
	return err
}

// BytesWritten mengembalikan jumlah byte yang berhasil ditulis.
func (s *StdoutWriter) BytesWritten() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.written
}

// Close menandai writer tertutup (tidak menutup os.Stdout).
func (s *StdoutWriter) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}
