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

func (b Bundle) payload() []byte { c := b; c.Signature = ""; d, _ := json.Marshal(c); return d }
func Sign(b Bundle, key ed25519.PrivateKey) Bundle {
	b.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, b.payload()))
	return b
}

// Verify: pubkey comes from vault config = single trust boundary MVP.
// Future option: pin pubkey outside vault. Fail-closed.
func Verify(b Bundle, pubB64 string, now time.Time) error {
	pub, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("bad pubkey")
	}
	sig, err := base64.StdEncoding.DecodeString(b.Signature)
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), b.payload(), sig) {
		return errors.New("bad signature")
	}
	if now.After(b.ExpiresAt) {
		return errors.New("scope expired")
	}
	return nil
}
func (b Bundle) Allows(host string) bool {
	host = strings.ToLower(host)
	for _, o := range b.Out {
		if host == o || strings.HasSuffix(host, "."+o) {
			return false
		}
	}
	for _, h := range b.Hosts {
		if host == h || strings.HasSuffix(host, "."+h) {
			return true
		}
	}
	return false
}
