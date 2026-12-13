package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVault_EncryptDecrypt(t *testing.T) {
	secret := "MySuperSecureMasterSecretKey123!"
	vault, err := NewVault(secret)
	if err != nil {
		t.Fatalf("failed to create vault: %v", err)
	}

	plaintext := "vless://a6c8e874-1234-5678-abcd@198.51.100.1:443?security=reality"
	encrypted, err := vault.EncryptString(plaintext)
	if err != nil {
		t.Fatalf("failed to encrypt string: %v", err)
	}

	if !IsEncrypted(encrypted) {
		t.Fatalf("expected encrypted header, got: %s", encrypted)
	}

	decrypted, err := vault.DecryptString(encrypted)
	if err != nil {
		t.Fatalf("failed to decrypt string: %v", err)
	}

	if decrypted != plaintext {
		t.Fatalf("expected decrypted '%s', got '%s'", plaintext, decrypted)
	}
}

func TestVault_EmptySecret(t *testing.T) {
	_, err := NewVault("")
	if err == nil {
		t.Fatalf("expected error creating vault with empty secret")
	}
}

func TestVault_NewVaultWithKey(t *testing.T) {
	// Invalid key lengths
	_, err := NewVaultWithKey([]byte("short-key"))
	if err == nil {
		t.Fatalf("expected error for key length != 32")
	}

	_, err = NewVaultWithKey(make([]byte, 64))
	if err == nil {
		t.Fatalf("expected error for 64-byte key")
	}

	// Valid 32-byte key
	validKey := make([]byte, 32)
	for i := range validKey {
		validKey[i] = byte(i + 1)
	}
	vault, err := NewVaultWithKey(validKey)
	if err != nil {
		t.Fatalf("failed to create vault with 32-byte key: %v", err)
	}

	enc, err := vault.EncryptString("test-secret-with-raw-key")
	if err != nil {
		t.Fatalf("encryption failed: %v", err)
	}
	dec, err := vault.DecryptString(enc)
	if err != nil || dec != "test-secret-with-raw-key" {
		t.Fatalf("decryption failed or mismatch: %s, err=%v", dec, err)
	}
}

func TestVault_WrongKey(t *testing.T) {
	vault1, _ := NewVault("CorrectSecretKey123")
	vault2, _ := NewVault("WrongSecretKey456")

	encrypted, err := vault1.EncryptString("secret-node-data")
	if err != nil {
		t.Fatalf("encryption failed: %v", err)
	}

	_, err = vault2.DecryptString(encrypted)
	if err == nil {
		t.Fatalf("expected decryption failure with wrong key, but got success")
	}
}

func TestVault_TamperDetection(t *testing.T) {
	vault, _ := NewVault("TamperTestSecret")
	encrypted, _ := vault.EncryptString("original-payload")

	chars := []rune(encrypted)
	if chars[len(chars)-2] == 'A' {
		chars[len(chars)-2] = 'B'
	} else {
		chars[len(chars)-2] = 'A'
	}
	corrupted := string(chars)

	_, err := vault.DecryptString(corrupted)
	if err == nil {
		t.Fatalf("expected authentication tag failure on tampered ciphertext, but succeeded")
	}
}

func TestVault_MapEncryption(t *testing.T) {
	vault, _ := NewVault("MapTestSecret")

	params := map[string]interface{}{
		"uuid":         "uuid-1234-5678",
		"public_key":   "pubkey-abcdef",
		"post_quantum": true,
		"flow":         "xtls-rprx-vision",
	}

	enc, err := vault.EncryptMap(params)
	if err != nil {
		t.Fatalf("failed to encrypt map: %v", err)
	}

	dec, err := vault.DecryptMap(enc)
	if err != nil {
		t.Fatalf("failed to decrypt map: %v", err)
	}

	if dec["uuid"] != "uuid-1234-5678" || dec["public_key"] != "pubkey-abcdef" {
		t.Fatalf("decrypted map contents mismatch: %v", dec)
	}

	// Decrypt invalid JSON map
	encInvalidJSON, err := vault.EncryptString("this is not json")
	if err != nil {
		t.Fatalf("encryption failed: %v", err)
	}
	_, err = vault.DecryptMap(encInvalidJSON)
	if err == nil {
		t.Fatalf("expected error decrypting non-JSON string into map")
	}
}

func TestCipher_ErrorsAndEdgeCases(t *testing.T) {
	// Key length errors
	_, err := EncryptAEAD([]byte("hello"), []byte("short"))
	if err == nil {
		t.Errorf("expected error with short key")
	}

	_, err = DecryptAEAD(EncryptedPayloadHeaderV1+"test", []byte("short"))
	if err == nil {
		t.Errorf("expected error with short key")
	}

	// Missing header prefix
	key := make([]byte, 32)
	_, err = DecryptAEAD("invalid_header_payload", key)
	if !errors.Is(err, ErrInvalidPayloadHeader) {
		t.Errorf("expected ErrInvalidPayloadHeader, got: %v", err)
	}

	// Invalid base64
	_, err = DecryptAEAD(EncryptedPayloadHeaderV1+"???invalid_b64???", key)
	if err == nil {
		t.Errorf("expected base64 decode error")
	}

	// Ciphertext too short (< 12 bytes nonce)
	shortB64 := base64.RawURLEncoding.EncodeToString([]byte("short"))
	_, err = DecryptAEAD(EncryptedPayloadHeaderV1+shortB64, key)
	if !errors.Is(err, ErrCiphertextTooShort) {
		t.Errorf("expected ErrCiphertextTooShort, got: %v", err)
	}
}

func TestKDF_PBKDF2_PerRecordRandomSalt(t *testing.T) {
	// Empty secret or short/nil salt must fail
	if _, _, err := DeriveKeyWithRandomSalt(""); err == nil {
		t.Fatalf("expected error for empty secret")
	}
	if _, err := DeriveKeyPBKDF2("my-password-123", nil, -1); err == nil {
		t.Fatalf("expected error for nil salt")
	}
	if _, err := DeriveKeyPBKDF2("my-password-123", []byte("too-short"), 1000); err == nil {
		t.Fatalf("expected error for short salt (< 16 bytes)")
	}

	// Valid random-salt derivation produces 32-byte key and unique 16-byte salts
	k1, s1, err := DeriveKeyWithRandomSalt("my-password-123")
	if err != nil || len(k1) != 32 || len(s1) < MinSaltLength {
		t.Fatalf("expected 32-byte key and >=16-byte salt, got len(k)=%d len(s)=%d err=%v", len(k1), len(s1), err)
	}
	k2, err := DeriveKeyPBKDF2("my-password-123", s1, DefaultPBKDF2Iterations)
	if err != nil || len(k2) != 32 || string(k1) != string(k2) {
		t.Fatalf("expected deterministic key re-derivation from same salt, err=%v", err)
	}

	// Vault v2 per-record random salt yields distinct ciphertexts for identical plaintext
	v, err := NewVault("vault-secret")
	if err != nil {
		t.Fatalf("NewVault failed: %v", err)
	}
	encA, err := v.EncryptString("same-plaintext")
	if err != nil {
		t.Fatalf("EncryptString A failed: %v", err)
	}
	encB, err := v.EncryptString("same-plaintext")
	if err != nil {
		t.Fatalf("EncryptString B failed: %v", err)
	}
	if encA == encB {
		t.Fatalf("expected distinct ciphertexts due to random per-record salt + nonce")
	}
	decA, err := v.DecryptString(encA)
	if err != nil || decA != "same-plaintext" {
		t.Fatalf("DecryptString A failed: %v", err)
	}
}

func TestIsEncrypted(t *testing.T) {
	if IsEncrypted("plain-string") {
		t.Errorf("plain-string should not be encrypted")
	}
	if IsEncrypted("") {
		t.Errorf("empty string should not be encrypted")
	}
	if !IsEncrypted(EncryptedPayloadHeader + "xyz123") {
		t.Errorf("string with v2 header should be encrypted")
	}
	if !IsEncrypted(EncryptedPayloadHeaderV1 + "xyz123") {
		t.Errorf("string with v1 header should be encrypted")
	}
}

func TestGenerateX25519KeyPair(t *testing.T) {
	kp, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("failed to generate X25519 keypair: %v", err)
	}
	if kp.PrivateKey == "" || kp.PublicKey == "" {
		t.Fatalf("expected non-empty keypair, got: %+v", kp)
	}
}

func TestGenerateVlessEncKeys(t *testing.T) {
	keys, err := GenerateVlessEncKeys()
	if err != nil {
		t.Fatalf("failed to generate VLESS Encryption keys: %v", err)
	}
	if keys.X25519.Decryption == "" || keys.X25519.Encryption == "" {
		t.Fatalf("expected non-empty X25519 vlessenc keys, got: %+v", keys.X25519)
	}
	if keys.MLKEM768.Decryption == "" || keys.MLKEM768.Encryption == "" {
		t.Fatalf("expected non-empty ML-KEM-768 vlessenc keys, got: %+v", keys.MLKEM768)
	}
}

func TestGenerateMLDSA65KeyPair(t *testing.T) {
	kp, err := GenerateMLDSA65KeyPair()
	if err != nil {
		t.Fatalf("GenerateMLDSA65KeyPair failed: %v", err)
	}
	seedBytes, err := base64.RawURLEncoding.DecodeString(kp.Seed)
	if err != nil || len(seedBytes) != 32 {
		t.Fatalf("expected 32-byte seed, got len=%d err=%v", len(seedBytes), err)
	}
	verifyBytes, err := base64.RawURLEncoding.DecodeString(kp.Verify)
	if err != nil || len(verifyBytes) != 1952 {
		t.Fatalf("expected 1952-byte ML-DSA-65 verify key, got len=%d err=%v", len(verifyBytes), err)
	}
	derived, err := DeriveMLDSA65VerifyKey(kp.Seed)
	if err != nil || derived != kp.Verify {
		t.Fatalf("expected derived verify key to match generated verify key, err=%v", err)
	}
}

func TestGenerateECHKeyPair(t *testing.T) {
	if _, err := GenerateECHKeyPair("", "xray", ""); err == nil {
		t.Fatalf("expected error for empty SNI")
	}
	if _, err := GenerateECHKeyPair("bad host!", "xray", ""); err == nil {
		t.Fatalf("expected error for invalid SNI")
	}

	xr, err := GenerateECHKeyPair("ech.example.test", "xray", "")
	if err != nil {
		t.Fatalf("xray ECH failed: %v", err)
	}
	if _, err := base64.StdEncoding.DecodeString(xr.ECHConfigList); err != nil {
		t.Fatalf("invalid xray ECHConfigList base64: %v", err)
	}
	if _, err := base64.StdEncoding.DecodeString(xr.ECHServerKeys); err != nil {
		t.Fatalf("invalid xray ECHServerKeys base64: %v", err)
	}

	sb, err := GenerateECHKeyPair("ech.example.test", "singbox", "")
	if err != nil {
		t.Fatalf("singbox ECH failed: %v", err)
	}
	if !strings.Contains(sb.ECHConfigList, "BEGIN ECH CONFIGS") || !strings.Contains(sb.ECHServerKeys, "BEGIN ECH KEYS") {
		t.Fatalf("expected PEM ECH blocks for singbox, got config=%q keys=%q", sb.ECHConfigList, sb.ECHServerKeys)
	}

	tmpDir := t.TempDir()
	hyPath := filepath.Join(tmpDir, "ech_test.pem")
	hy, err := GenerateECHKeyPair("ech.example.test", "hysteria", hyPath)
	if err != nil {
		t.Fatalf("hysteria ECH failed: %v", err)
	}
	if hy.ECHKeyPath != hyPath {
		t.Fatalf("expected ECHKeyPath=%s got=%s", hyPath, hy.ECHKeyPath)
	}
	rawPem, err := os.ReadFile(hyPath)
	if err != nil || !strings.Contains(string(rawPem), "BEGIN ECH KEYS") || !strings.Contains(string(rawPem), "BEGIN ECH CONFIGS") {
		t.Fatalf("expected written ECH PEM file, err=%v", err)
	}
}

func TestSelfSignedCertAndStatus(t *testing.T) {
	tmpDir := t.TempDir()
	certPath := filepath.Join(tmpDir, "hysteria.crt")
	keyPath := filepath.Join(tmpDir, "hysteria.key")

	stMissing := InspectCertStatus(CertRequest{CertPath: certPath, KeyPath: keyPath, Lang: "en"})
	if stMissing.Exists || !stMissing.NeedsReissue {
		t.Fatalf("expected missing cert status to require reissue, got: %+v", stMissing)
	}

	st, err := EnsureSelfSignedCert(CertRequest{
		CertPath:     certPath,
		KeyPath:      keyPath,
		ServerDomain: "vpn.example.com",
		ServerIP:     "203.0.113.10",
		SNIs:         []string{"edge.example.org"},
		ExpectedSNIs: []string{"edge.example.org"},
		Lang:         "ru",
	})
	if err != nil {
		t.Fatalf("EnsureSelfSignedCert failed: %v", err)
	}
	if !st.Exists || !st.Valid || !st.KeyMatches || st.NeedsReissue || len(st.FingerprintSHA256) != 64 {
		t.Fatalf("expected valid cert status, got: %+v", st)
	}
	if st.CommonName != "edge.example.org" || st.DaysLeft < 3600 {
		t.Fatalf("unexpected cert metadata: %+v", st)
	}

	// Missing SNI triggers NeedsReissue
	stNeedSNI := InspectCertStatus(CertRequest{
		CertPath:     certPath,
		KeyPath:      keyPath,
		ExpectedSNIs: []string{"new.other.net"},
		Lang:         "en",
	})
	if !stNeedSNI.NeedsReissue || stNeedSNI.Valid {
		t.Fatalf("expected missing SNI to trigger needs_reissue, got: %+v", stNeedSNI)
	}

	// Key mismatch triggers NeedsReissue
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(otherKey)}), 0o600)
	stMismatch := InspectCertStatus(CertRequest{CertPath: certPath, KeyPath: keyPath, Lang: "en"})
	if stMismatch.KeyMatches || !stMismatch.NeedsReissue || stMismatch.Valid {
		t.Fatalf("expected key mismatch detection, got: %+v", stMismatch)
	}
}

func TestGenerateShadowsocksKey(t *testing.T) {
	k128, err := GenerateShadowsocksKey("2022-blake3-aes-128-gcm")
	if err != nil {
		t.Fatalf("ss 128 key failed: %v", err)
	}
	b128, err := base64.StdEncoding.DecodeString(k128)
	if err != nil || len(b128) != 16 {
		t.Fatalf("expected 16-byte ss 2022 128 key, got len=%d err=%v", len(b128), err)
	}
	k256, err := GenerateShadowsocksKey("2022-blake3-aes-256-gcm")
	if err != nil {
		t.Fatalf("ss 256 key failed: %v", err)
	}
	b256, err := base64.StdEncoding.DecodeString(k256)
	if err != nil || len(b256) != 32 {
		t.Fatalf("expected 32-byte ss 2022 256 key, got len=%d err=%v", len(b256), err)
	}
}
