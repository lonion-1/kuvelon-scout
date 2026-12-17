package events

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
)

func Hash(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:])
}
func EvidenceHash(fp Fingerprint) string {
	c := fp
	c.TLSExpiry = ""
	d, _ := json.Marshal(c)
	return Hash(string(d))
}
