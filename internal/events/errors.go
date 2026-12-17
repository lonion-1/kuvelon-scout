package events

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/url"
)

// Kode error simbolik aman (tanpa raw URL, host, header, atau token) untuk event dan health manifest.
const (
	ErrCodeNone            = ""
	ErrCodeCanceled        = "ctx_cancelled"
	ErrCodeTimeout         = "request_timeout"
	ErrCodeNetwork         = "network_error"
	ErrCodeDNS             = "dns_error"
	ErrCodeTLS             = "tls_error"
	ErrCodeRedirectLimit   = "redirect_limit"
	ErrCodeBlockedScope    = "blocked_scope"
	ErrCodeBlockedNetguard = "blocked_netguard"
	ErrCodeBlockedRobots   = "blocked_robots"
	ErrCodeRobotsError     = "robots_error"
	ErrCodeBreakerOpen     = "breaker_open"
	ErrCodeKillSwitch      = "kill_switch"
	ErrCodeBudgetProgram   = "budget_program"
	ErrCodeBudgetRun       = "budget_run"
	ErrCodeInvalidURL      = "invalid_url"
	ErrCodeEOF             = "unexpected_eof"
	ErrCodeUnknown         = "unknown_error"
)

var validErrorCodes = map[string]bool{
	ErrCodeNone:            true,
	ErrCodeCanceled:        true,
	ErrCodeTimeout:         true,
	ErrCodeNetwork:         true,
	ErrCodeDNS:             true,
	ErrCodeTLS:             true,
	ErrCodeRedirectLimit:   true,
	ErrCodeBlockedScope:    true,
	ErrCodeBlockedNetguard: true,
	ErrCodeBlockedRobots:   true,
	ErrCodeRobotsError:     true,
	ErrCodeBreakerOpen:     true,
	ErrCodeKillSwitch:      true,
	ErrCodeBudgetProgram:   true,
	ErrCodeBudgetRun:       true,
	ErrCodeInvalidURL:      true,
	ErrCodeEOF:             true,
	ErrCodeUnknown:         true,
}

// IsValidErrorCode mengembalikan true bila code masuk daftar simbolik aman.
func IsValidErrorCode(code string) bool {
	return validErrorCodes[code]
}

// IsCanceledError mendeteksi pembatalan context secara aman tanpa membaca teks error mentah.
func IsCanceledError(err error) bool {
	return err != nil && errors.Is(err, context.Canceled)
}

// IsTimeoutError mendeteksi timeout context maupun net.Error.
func IsTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// ClassifyError memetakan error transport ke kode simbolik aman (fail-closed -> unknown_error).
func ClassifyError(err error) string {
	if err == nil {
		return ErrCodeNone
	}
	if IsCanceledError(err) {
		return ErrCodeCanceled
	}
	if IsTimeoutError(err) {
		return ErrCodeTimeout
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return ErrCodeDNS
	}

	var unkAuth x509.UnknownAuthorityError
	var certInvalid x509.CertificateInvalidError
	var hostErr x509.HostnameError
	if errors.As(err, &unkAuth) || errors.As(err, &certInvalid) || errors.As(err, &hostErr) {
		return ErrCodeTLS
	}

	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrCodeEOF
	}
	if errors.Is(err, net.ErrClosed) {
		return ErrCodeNetwork
	}

	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return ErrCodeNetwork
	}

	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		if urlErr.Timeout() {
			return ErrCodeTimeout
		}
		if inner := ClassifyError(urlErr.Err); inner != ErrCodeUnknown {
			return inner
		}
		return ErrCodeNetwork
	}

	return ErrCodeUnknown
}
