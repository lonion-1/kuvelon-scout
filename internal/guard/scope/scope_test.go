package scope

import (
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"testing"
	"time"
)

func TestVerifyAllowsRedirect(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	b := Sign(Bundle{WatchID: "w1", Hosts: []string{"example.com"}, Out: []string{"admin.example.com"}, ExpiresAt: time.Now().Add(time.Hour)}, priv)
	if err := Verify(b, base64.StdEncoding.EncodeToString(pub), time.Now()); err != nil {
		t.Fatal(err)
	}
	if !b.Allows("www.example.com") || b.Allows("admin.example.com") || b.Allows("evil.com") {
		t.Fatal("allows")
	}
	g := RedirectGuard(b, RedirectPolicy{MaxHop: 3})
	req, _ := http.NewRequest("GET", "https://evil.com/", nil)
	if g(req, nil) == nil {
		t.Fatal("redirect")
	}
	b.Hosts = []string{"tampered.com"}
	if Verify(b, base64.StdEncoding.EncodeToString(pub), time.Now()) == nil {
		t.Fatal("tamper")
	}
}
