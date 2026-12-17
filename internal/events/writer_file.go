package events

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const defaultFileWriterBuf = 64 * 1024

// FileWriter menulis event JSONL append-only (mode 0600) dengan buffer dan flush/fsync aman.
type FileWriter struct {
	mu            sync.Mutex
	f             *os.File
	bw            *bufio.Writer
	flushInterval time.Duration
	lastFlush     time.Time
	validate      func(any) error
	closed        bool
	written       int64
}

// NewFileWriter membuka file output JSONL secara append-only dengan izin privat 0600.
func NewFileWriter(path string, flushInterval time.Duration, validate func(any) error) (*FileWriter, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("path file output JSONL kosong")
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err == nil && st.IsDir() {
		_ = f.Close()
		return nil, errors.New("path output menunjuk ke direktori, bukan file")
	}
	if flushInterval < 0 {
		flushInterval = 0
	}
	return &FileWriter{
		f:             f,
		bw:            bufio.NewWriterSize(f, defaultFileWriterBuf),
		flushInterval: flushInterval,
		lastFlush:     time.Now(),
		validate:      validate,
	}, nil
}

// WriteJSON memvalidasi (opsional), mem-marshal ke JSON satu baris, lalu menulis ke buffer file.
func (fw *FileWriter) WriteJSON(v any) error {
	if fw.validate != nil {
		if err := fw.validate(v); err != nil {
			return err
		}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return fw.WriteRawJSONL(b)
}

// WriteRawJSONL menulis satu baris JSON valid tanpa CR/LF mentah ke buffer append-only.
func (fw *FileWriter) WriteRawJSONL(line []byte) error {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 || bytes.ContainsAny(trimmed, "\r\n") || !json.Valid(trimmed) {
		return ErrInvalidJSONL
	}

	fw.mu.Lock()
	defer fw.mu.Unlock()
	if fw.closed {
		return ErrWriterClosed
	}

	n1, err := fw.bw.Write(trimmed)
	if err != nil {
		return err
	}
	if err := fw.bw.WriteByte('\n'); err != nil {
		fw.written += int64(n1)
		return err
	}
	fw.written += int64(n1 + 1)

	if fw.flushInterval == 0 || time.Since(fw.lastFlush) >= fw.flushInterval {
		if err := fw.bw.Flush(); err != nil {
			return err
		}
		fw.lastFlush = time.Now()
	}
	return nil
}

// Flush mendorong seluruh byte buffer ke OS.
func (fw *FileWriter) Flush() error {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if fw.closed {
		return ErrWriterClosed
	}
	if err := fw.bw.Flush(); err != nil {
		return err
	}
	fw.lastFlush = time.Now()
	return nil
}

// Sync melakukan flush buffer dan fsync ke media penyimpanan.
func (fw *FileWriter) Sync() error {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if fw.closed {
		return ErrWriterClosed
	}
	if err := fw.bw.Flush(); err != nil {
		return err
	}
	fw.lastFlush = time.Now()
	return fw.f.Sync()
}

// BytesWritten mengembalikan jumlah byte yang telah diserahkan ke buffer/file.
func (fw *FileWriter) BytesWritten() int64 {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	return fw.written
}

// Close melakukan flush, fsync, lalu menutup file secara aman.
func (fw *FileWriter) Close() error {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if fw.closed {
		return nil
	}
	fw.closed = true
	flushErr := fw.bw.Flush()
	syncErr := fw.f.Sync()
	closeErr := fw.f.Close()
	return errors.Join(flushErr, syncErr, closeErr)
}
