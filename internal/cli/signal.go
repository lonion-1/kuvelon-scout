package cli

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// Exit code deterministik kuvelon-scout.
const (
	ExitOK      = 0
	ExitFatal   = 1
	ExitPartial = 2
	ExitAborted = 130
)

// WithShutdownSignals mengembalikan context yang otomatis batal saat menerima SIGINT/SIGTERM.
func WithShutdownSignals(parent context.Context) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	return signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
}

// ExitCodeFor memetakan status akhir run ke exit code deterministik.
func ExitCodeFor(killed bool, hadFatal bool, hadPartial bool) int {
	if killed {
		return ExitAborted
	}
	if hadFatal {
		return ExitFatal
	}
	if hadPartial {
		return ExitPartial
	}
	return ExitOK
}
