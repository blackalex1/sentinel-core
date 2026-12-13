package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
)

const (
	// DefaultPBKDF2Iterations is the default PBKDF2-HMAC-SHA256 iteration count.
	DefaultPBKDF2Iterations = 100000
	// DefaultSaltLength is the standard random salt length in bytes (128 bits).
	DefaultSaltLength = 16
	// MinSaltLength enforces at least 128 bits of random salt entropy.
	MinSaltLength = 16
)

// GenerateSalt generates a cryptographically random salt of at least MinSaltLength bytes.
func GenerateSalt(length int) ([]byte, error) {
	if length < MinSaltLength {
		length = DefaultSaltLength
	}
	salt := make([]byte, length)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("failed to generate random salt: %w", err)
	}
	return salt, nil
}

// DeriveKeyPBKDF2 derives a 32-byte (256-bit) encryption key from a master secret and explicit salt using PBKDF2-HMAC-SHA256.
func DeriveKeyPBKDF2(secret string, salt []byte, iterations int) ([]byte, error) {
	if secret == "" {
		return nil, fmt.Errorf("master secret key cannot be empty")
	}
	if len(salt) < MinSaltLength {
		return nil, fmt.Errorf("salt must be at least %d bytes", MinSaltLength)
	}
	if iterations <= 0 {
		iterations = DefaultPBKDF2Iterations
	}

	prf := hmac.New(sha256.New, []byte(secret))
	keyLength := 32 // 256 bits

	numBlocks := (keyLength + sha256.Size - 1) / sha256.Size
	var derivedKey []byte

	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		var blockBytes [4]byte
		binary.BigEndian.PutUint32(blockBytes[:], uint32(block))
		prf.Write(blockBytes[:])
		u := prf.Sum(nil)

		t := make([]byte, len(u))
		copy(t, u)

		for iter := 1; iter < iterations; iter++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(nil)
			for k := 0; k < len(t); k++ {
				t[k] ^= u[k]
			}
		}
		derivedKey = append(derivedKey, t...)
	}

	return derivedKey[:keyLength], nil
}

// DeriveKeyWithRandomSalt generates a random salt and derives a 32-byte PBKDF2 key from secret.
func DeriveKeyWithRandomSalt(secret string) ([]byte, []byte, error) {
	salt, err := GenerateSalt(DefaultSaltLength)
	if err != nil {
		return nil, nil, err
	}
	key, err := DeriveKeyPBKDF2(secret, salt, DefaultPBKDF2Iterations)
	if err != nil {
		return nil, nil, err
	}
	return key, salt, nil
}
