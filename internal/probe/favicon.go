package probe

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"math/bits"
	"strings"
)

const faviconBase64LineWidth = 76

// FaviconHashes menghitung hash favicon standar Shodan/httpx:
// MurmurHash3_x86_32 (seed 0) atas base64 RFC 2045 (wrap 76 karakter + '\n'),
// beserta digest SHA-256 atas byte favicon mentah.
func FaviconHashes(data []byte) (int32, string) {
	sha := sha256.Sum256(data)
	shaHex := hex.EncodeToString(sha[:])
	if len(data) == 0 {
		return 0, shaHex
	}
	wrapped := wrapBase6476(data)
	mmh3 := murmur3Sum32([]byte(wrapped), 0)
	return int32(mmh3), shaHex
}

// wrapBase6476 mengkodekan data ke base64 lalu memecah per 76 karakter diakhiri '\n'.
func wrapBase6476(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	encoded := base64.StdEncoding.EncodeToString(data)
	var b strings.Builder
	b.Grow(len(encoded) + (len(encoded)/faviconBase64LineWidth + 1))
	for i := 0; i < len(encoded); i += faviconBase64LineWidth {
		end := i + faviconBase64LineWidth
		if end > len(encoded) {
			end = len(encoded)
		}
		b.WriteString(encoded[i:end])
		b.WriteByte('\n')
	}
	return b.String()
}

// murmur3Sum32 mengimplementasikan MurmurHash3_x86_32 murni (little-endian).
func murmur3Sum32(data []byte, seed uint32) uint32 {
	const (
		c1 uint32 = 0xcc9e2d51
		c2 uint32 = 0x1b873593
	)

	h1 := seed
	nblocks := len(data) / 4
	for i := 0; i < nblocks; i++ {
		k1 := binary.LittleEndian.Uint32(data[i*4:])
		k1 *= c1
		k1 = bits.RotateLeft32(k1, 15)
		k1 *= c2

		h1 ^= k1
		h1 = bits.RotateLeft32(h1, 13)
		h1 = h1*5 + 0xe6546b64
	}

	tail := data[nblocks*4:]
	var k1 uint32
	switch len(tail) {
	case 3:
		k1 ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k1 ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k1 ^= uint32(tail[0])
		k1 *= c1
		k1 = bits.RotateLeft32(k1, 15)
		k1 *= c2
		h1 ^= k1
	}

	h1 ^= uint32(len(data))
	h1 ^= h1 >> 16
	h1 *= 0x85ebca6b
	h1 ^= h1 >> 13
	h1 *= 0xc2b2ae35
	h1 ^= h1 >> 16
	return h1
}
