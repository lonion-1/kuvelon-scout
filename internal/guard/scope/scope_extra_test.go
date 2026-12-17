package scope

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"
)

func TestScope_NormalizationAndWildcard(t *testing.T) {
	b := Bundle{
		Hosts: []string{"Example.COM.", "*.sub.org", ""},
		Out:   []string{"Admin.Example.COM."},
	}
	if !b.Allows("api.example.com.") {
		t.Fatal("api.example.com. seharusnya diizinkan")
	}
	if b.Allows("admin.example.com") {
		t.Fatal("admin.example.com seharusnya ditolak (Out case-insensitive + trailing dot)")
	}
	if !b.Allows("a.sub.org") {
		t.Fatal("a.sub.org seharusnya cocok dengan *.sub.org")
	}
	if b.Allows("sub.org") {
		t.Fatal("apex sub.org tidak boleh cocok dengan *.sub.org")
	}
	if b.Allows("") {
		t.Fatal("host kosong wajib ditolak")
	}
}

func TestVerify_RejectsBadSigSizeAndZeroExpiry(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	now := time.Now()

	bShort := Bundle{
		WatchID:   "w1",
		Hosts:     []string{"example.com"},
		ExpiresAt: now.Add(time.Hour),
		Signature: base64.StdEncoding.EncodeToString([]byte("pendek")),
	}
	if err := Verify(bShort, pubB64, now); err == nil {
		t.Fatal("signature pendek seharusnya ditolak")
	}

	bZero := Sign(Bundle{
		WatchID: "w1",
		Hosts:   []string{"example.com"},
	}, priv)
	if err := Verify(bZero, pubB64, now); err == nil {
		t.Fatal("ExpiresAt kosong seharusnya ditolak")
	}
}
