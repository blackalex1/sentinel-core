package crypto

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Vault handles encrypting and decrypting sensitive database records and parameter blobs.
type Vault struct {
	key          []byte
	masterSecret string
}

// NewVault creates a password/secret-backed Vault that generates a fresh random 16-byte salt per encryption.
func NewVault(masterSecret string) (*Vault, error) {
	if masterSecret == "" {
		return nil, fmt.Errorf("master secret key cannot be empty")
	}
	return &Vault{masterSecret: masterSecret}, nil
}

// NewVaultWithKey creates a Vault instance directly with a 32-byte key.
func NewVaultWithKey(key []byte) (*Vault, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("vault key must be exactly 32 bytes, got %d", len(key))
	}
	keyCopy := make([]byte, 32)
	copy(keyCopy, key)
	return &Vault{key: keyCopy}, nil
}

// EncryptMap serializes a map of parameters to JSON and encrypts it with AEAD.
func (v *Vault) EncryptMap(data map[string]interface{}) (string, error) {
	jsonBytes, err := json.Marshal(data)
	if err != nil {
		return "", fmt.Errorf("failed to serialize data map to JSON: %w", err)
	}
	return v.encryptBytes(jsonBytes)
}

// DecryptMap decrypts an AEAD encrypted payload string and deserializes it back to a map.
func (v *Vault) DecryptMap(encryptedPayload string) (map[string]interface{}, error) {
	decryptedBytes, err := v.decryptBytes(encryptedPayload)
	if err != nil {
		return nil, err
	}

	var result map[string]interface{}
	if err := json.Unmarshal(decryptedBytes, &result); err != nil {
		return nil, fmt.Errorf("failed to parse decrypted JSON map: %w", err)
	}
	return result, nil
}

// EncryptString encrypts a single plaintext string.
func (v *Vault) EncryptString(plaintext string) (string, error) {
	return v.encryptBytes([]byte(plaintext))
}

// DecryptString decrypts an encrypted string.
func (v *Vault) DecryptString(encryptedStr string) (string, error) {
	bytes, err := v.decryptBytes(encryptedStr)
	if err != nil {
		return "", err
	}
	return string(bytes), nil
}

func (v *Vault) encryptBytes(plaintext []byte) (string, error) {
	if v.masterSecret != "" {
		return EncryptWithSecret(plaintext, v.masterSecret)
	}
	return EncryptAEAD(plaintext, v.key)
}

func (v *Vault) decryptBytes(encryptedStr string) ([]byte, error) {
	if v.masterSecret != "" {
		return DecryptWithSecret(encryptedStr, v.masterSecret)
	}
	return DecryptAEAD(encryptedStr, v.key)
}

// IsEncrypted checks if a string has a sentinel encrypted payload header (v2 salted or v1 raw-key).
func IsEncrypted(val string) bool {
	return strings.HasPrefix(val, EncryptedPayloadHeader) || strings.HasPrefix(val, EncryptedPayloadHeaderV1)
}
