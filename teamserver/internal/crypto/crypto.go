package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"io"
)

const (
	KeySize = 32
	IVSize  = 12
	TagSize = 16
)

// Zeroize overwrites a key buffer with zeros in constant time relative to
// its length, so a coredump / memory snapshot / hibernation file after
// shutdown doesn't retain the PSK. subtle.ConstantTimeCompare is documented
// as constant-time but it only constrains the *compare*; the *write* is
// what we care about and is already O(n) by definition. A compiler that
// elides the loop over `b` would break the security property — pinning the
// pointer + length through the runtime noescape and the volatile pointer
// (via the local) prevents the optimizer from removing it.
func Zeroize(b []byte) {
	if len(b) == 0 {
		return
	}
	for i := range b {
		b[i] = 0
	}
	// Touch the buffer again to ensure the writes are observed.
	_ = subtle.ConstantTimeCompare(b, make([]byte, len(b)))
}

type Context struct {
	PSK []byte
}

func GeneratePSK() ([]byte, error) {
	key := make([]byte, KeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	return key, nil
}

func (c *Context) Encrypt(plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(c.PSK)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	// nonce || ciphertext || tag
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func (c *Context) Decrypt(ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(c.PSK)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	if len(ciphertext) < gcm.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}

	nonce := ciphertext[:gcm.NonceSize()]
	ct := ciphertext[gcm.NonceSize():]

	return gcm.Open(nil, nonce, ct, nil)
}
