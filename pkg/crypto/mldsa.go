package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// MLDSA65KeyPair represents an Xray REALITY compatible ML-DSA-65 seed and verification public key.
type MLDSA65KeyPair struct {
	Seed   string `json:"seed"`
	Verify string `json:"verify"`
}

// GenerateMLDSA65KeyPair generates a NIST FIPS 204 ML-DSA-65 seed (32 bytes) and verify key (1952 bytes)
// encoded in unpadded base64url matching `xray mldsa65`.
func GenerateMLDSA65KeyPair() (*MLDSA65KeyPair, error) {
	var seed [mldsa65.SeedSize]byte
	if _, err := io.ReadFull(rand.Reader, seed[:]); err != nil {
		return nil, fmt.Errorf("failed to generate ML-DSA-65 seed: %w", err)
	}
	pk, _ := mldsa65.NewKeyFromSeed(&seed)
	return &MLDSA65KeyPair{
		Seed:   base64.RawURLEncoding.EncodeToString(seed[:]),
		Verify: base64.RawURLEncoding.EncodeToString(pk.Bytes()),
	}, nil
}

// DeriveMLDSA65VerifyKey derives the unpadded base64url verify key from a 32-byte base64url seed.
func DeriveMLDSA65VerifyKey(seedB64 string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(seedB64), "="))
	if err != nil {
		return "", fmt.Errorf("invalid base64url ML-DSA-65 seed: %w", err)
	}
	if len(raw) != mldsa65.SeedSize {
		return "", fmt.Errorf("invalid ML-DSA-65 seed length %d: expected %d bytes", len(raw), mldsa65.SeedSize)
	}
	var seed [mldsa65.SeedSize]byte
	copy(seed[:], raw)
	pk, _ := mldsa65.NewKeyFromSeed(&seed)
	return base64.RawURLEncoding.EncodeToString(pk.Bytes()), nil
}
