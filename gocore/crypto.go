package ajkcore

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"

	"golang.org/x/crypto/chacha20poly1305"
)

// HMAC / HKDF / AEAD used by the AJK wire protocol (ajk/proto.py).

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

// hkdf32 is HKDF-SHA256 (RFC 5869) with a single 32 byte output block.
func hkdf32(ikm, salt []byte, info string) []byte {
	prk := hmacSHA256(salt, ikm)
	return hmacSHA256(prk, append([]byte(info), 1))
}

func sha256Sum(d []byte) []byte { s := sha256.Sum256(d); return s[:] }
func sha1Sum(d []byte) []byte   { s := sha1.Sum(d); return s[:] }

const aeadTag = 16

// aeadCipher is ChaCha20-Poly1305 without AAD, nonce = 64-bit little endian counter + 4 zero bytes (the AJK frames).
type aeadCipher struct {
	a     cipher.AEAD
	nonce [12]byte
}

func newAeadCipher(key []byte) *aeadCipher {
	a, err := chacha20poly1305.New(key)
	if err != nil {
		panic(err) // key is always 32 bytes (HKDF output)
	}
	return &aeadCipher{a: a}
}

func (c *aeadCipher) setNonce(counter uint64) {
	binary.LittleEndian.PutUint64(c.nonce[:8], counter)
}

// seal appends ciphertext||tag of plain to dst.
func (c *aeadCipher) seal(dst []byte, counter uint64, plain []byte) []byte {
	c.setNonce(counter)
	return c.a.Seal(dst, c.nonce[:], plain, nil)
}

func (c *aeadCipher) open(counter uint64, data []byte) ([]byte, error) {
	if len(data) < aeadTag {
		return nil, ajkErr("short frame")
	}
	c.setNonce(counter)
	out, err := c.a.Open(data[:0], c.nonce[:], data, nil)
	if err != nil {
		return nil, ajkErr("bad frame (authentication failed)")
	}
	return out, nil
}
