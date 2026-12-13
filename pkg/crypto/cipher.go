package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

var (
	// ErrInvalidPayloadHeader indicates the ciphertext is missing the expected sentinel header prefix.
	ErrInvalidPayloadHeader = errors.New("invalid payload header")
	// ErrCiphertextTooShort indicates the decoded ciphertext is shorter than the required salt/nonce overhead.
	ErrCiphertextTooShort = errors.New("ciphertext is too short")
)

// CipherAlgorithm defines supported AEAD algorithms
type CipherAlgorithm string

const (
	AlgAES256GCM CipherAlgorithm = "aes-256-gcm"
)

const (
	// EncryptedPayloadHeaderV1 is used for raw 32-byte key AES-256-GCM encryption (<nonce || ciphertext>).
	EncryptedPayloadHeaderV1 = "enc:v1:aes-gcm:"
	// EncryptedPayloadHeader is the modern v2 envelope with per-payload random 16-byte PBKDF2 salt (<salt || nonce || ciphertext>).
	EncryptedPayloadHeader = "enc:v2:aes-gcm:"
)

func sealAESGCM(plaintext, key []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("encryption key must be exactly 32 bytes (256 bits), got %d bytes", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM AEAD: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("failed to generate random nonce: %w", err)
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func openAESGCM(rawNonceAndCiphertext, key []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("decryption key must be exactly 32 bytes (256 bits), got %d bytes", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM AEAD: %w", err)
	}
	nonceSize := gcm.NonceSize()
	if len(rawNonceAndCiphertext) < nonceSize {
		return nil, fmt.Errorf("%w: corrupted payload", ErrCiphertextTooShort)
	}
	nonce, ciphertext := rawNonceAndCiphertext[:nonceSize], rawNonceAndCiphertext[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("AEAD authentication/decryption failed: incorrect key or corrupted data (%w)", err)
	}
	return plaintext, nil
}

// EncryptAEAD encrypts plaintext with a raw 32-byte key using AES-256-GCM and a random 12-byte nonce.
// Format: enc:v1:aes-gcm:<base64(nonce || ciphertext)>
func EncryptAEAD(plaintext []byte, key []byte) (string, error) {
	sealed, err := sealAESGCM(plaintext, key)
	if err != nil {
		return "", err
	}
	return EncryptedPayloadHeaderV1 + base64.RawURLEncoding.EncodeToString(sealed), nil
}

// DecryptAEAD decrypts an enc:v1:aes-gcm payload with a raw 32-byte key.
func DecryptAEAD(encryptedStr string, key []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("decryption key must be exactly 32 bytes (256 bits), got %d bytes", len(key))
	}
	if !strings.HasPrefix(encryptedStr, EncryptedPayloadHeaderV1) {
		return nil, fmt.Errorf("%w: missing '%s'", ErrInvalidPayloadHeader, EncryptedPayloadHeaderV1)
	}
	rawBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(encryptedStr, EncryptedPayloadHeaderV1))
	if err != nil {
		return nil, fmt.Errorf("failed to decode base64 ciphertext: %w", err)
	}
	return openAESGCM(rawBytes, key)
}

// EncryptWithSecret derives a fresh key using a per-payload random 16-byte salt and encrypts plaintext.
// Format: enc:v2:aes-gcm:<base64(salt || nonce || ciphertext)>
func EncryptWithSecret(plaintext []byte, secret string) (string, error) {
	key, salt, err := DeriveKeyWithRandomSalt(secret)
	if err != nil {
		return "", err
	}
	sealed, err := sealAESGCM(plaintext, key)
	if err != nil {
		return "", err
	}
	envelope := make([]byte, 0, len(salt)+len(sealed))
	envelope = append(envelope, salt...)
	envelope = append(envelope, sealed...)
	return EncryptedPayloadHeader + base64.RawURLEncoding.EncodeToString(envelope), nil
}

// DecryptWithSecret extracts the per-payload random salt from enc:v2:aes-gcm, re-derives the key, and decrypts plaintext.
func DecryptWithSecret(encryptedStr string, secret string) ([]byte, error) {
	if secret == "" {
		return nil, fmt.Errorf("master secret key cannot be empty")
	}
	if !strings.HasPrefix(encryptedStr, EncryptedPayloadHeader) {
		return nil, fmt.Errorf("%w: missing '%s'", ErrInvalidPayloadHeader, EncryptedPayloadHeader)
	}
	rawBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(encryptedStr, EncryptedPayloadHeader))
	if err != nil {
		return nil, fmt.Errorf("failed to decode base64 ciphertext: %w", err)
	}
	if len(rawBytes) < DefaultSaltLength {
		return nil, fmt.Errorf("%w: missing random salt", ErrCiphertextTooShort)
	}
	salt := rawBytes[:DefaultSaltLength]
	rest := rawBytes[DefaultSaltLength:]
	key, err := DeriveKeyPBKDF2(secret, salt, DefaultPBKDF2Iterations)
	if err != nil {
		return nil, err
	}
	return openAESGCM(rest, key)
}
