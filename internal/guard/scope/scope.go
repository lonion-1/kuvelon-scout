package scope

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

type Bundle struct {
	WatchID   string    `json:"watch_id"`
	Hosts     []string  `json:"hosts"`
	Out       []string  `json:"out"`
	ExpiresAt time.Time `json:"expires_at"`
	Signature string    `json:"signature"`
}

func (b Bundle) payloadChecked() ([]byte, error) {
	c := b
	c.Signature = ""
	return json.Marshal(c)
}

func Sign(b Bundle, key ed25519.PrivateKey) Bundle {
	d, err := b.payloadChecked()
	if err != nil {
		return b
	}
	b.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, d))
	return b
}

// Verify: pubkey berasal dari config vault = single trust boundary MVP.
// Opsi masa depan: pin pubkey di luar vault. Fail-closed.
func Verify(b Bundle, pubB64 string, now time.Time) error {
	pub, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("bad pubkey")
	}
	sig, err := base64.StdEncoding.DecodeString(b.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("bad signature size")
	}
	payload, err := b.payloadChecked()
	if err != nil {
		return errors.New("bad scope payload")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), payload, sig) {
		return errors.New("bad signature")
	}
	if b.ExpiresAt.IsZero() || now.After(b.ExpiresAt) {
		return errors.New("scope expired")
	}
	return nil
}

func normalizeHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

func matchScopePattern(host, pattern string) bool {
	p := normalizeHost(pattern)
	if p == "" {
		return false
	}
	if strings.HasPrefix(p, "*.") {
		suffix := p[1:]
		return len(host) > len(suffix) && strings.HasSuffix(host, suffix)
	}
	return host == p || strings.HasSuffix(host, "."+p)
}

func (b Bundle) Allows(host string) bool {
	host = normalizeHost(host)
	if host == "" {
		return false
	}
	for _, o := range b.Out {
		if matchScopePattern(host, o) {
			return false
		}
	}
	for _, h := range b.Hosts {
		if matchScopePattern(host, h) {
			return true
		}
	}
	return false
}
