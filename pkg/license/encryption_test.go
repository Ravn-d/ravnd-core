package license

import (
	"crypto/mlkem"
	"encoding/base64"
	"testing"
	"time"

	"crypto/rand"
	"io"

	"golang.org/x/crypto/curve25519"
)

func testLicense() *License {
	return &License{
		Key:         "test-20260303-abc123",
		Type:        "professional",
		Customer:    "Test Corp",
		Email:       "test@testcorp.com",
		IssuedAt:    time.Now(),
		ValidUntil:  time.Now().AddDate(1, 0, 0),
		Features:    []string{"logs", "agents", "alerts", "dns_enrichment"},
		DeviceLimit: 50,
	}
}

func generateMLKEMKeys(t *testing.T) (*mlkem.DecapsulationKey768, *mlkem.EncapsulationKey768) {
	t.Helper()
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatalf("failed to generate ML-KEM-768 key: %v", err)
	}
	return dk, dk.EncapsulationKey()
}

func TestMLKEMEncryptDecryptRoundTrip(t *testing.T) {
	dk, ek := generateMLKEMKeys(t)

	enc, err := NewEncryptor(ek.Bytes(), dk.Bytes())
	if err != nil {
		t.Fatalf("failed to create encryptor: %v", err)
	}

	original := testLicense()
	lic := testLicense()

	if err := enc.EncryptLicense(lic); err != nil {
		t.Fatalf("encryption failed: %v", err)
	}

	if lic.EncryptedData == "" || lic.EncryptedKey == "" {
		t.Fatal("encrypted fields are empty")
	}

	if err := enc.DecryptLicense(lic); err != nil {
		t.Fatalf("decryption failed: %v", err)
	}

	if lic.Key != original.Key {
		t.Errorf("key mismatch: got %s, want %s", lic.Key, original.Key)
	}
	if lic.Customer != original.Customer {
		t.Errorf("customer mismatch: got %s, want %s", lic.Customer, original.Customer)
	}
	if lic.Type != original.Type {
		t.Errorf("type mismatch: got %s, want %s", lic.Type, original.Type)
	}
	if lic.DeviceLimit != original.DeviceLimit {
		t.Errorf("device limit mismatch: got %d, want %d", lic.DeviceLimit, original.DeviceLimit)
	}
	if len(lic.Features) != len(original.Features) {
		t.Errorf("features length mismatch: got %d, want %d", len(lic.Features), len(original.Features))
	}
}

func TestMLKEMEncryptSetsCryptoVersion(t *testing.T) {
	_, ek := generateMLKEMKeys(t)

	enc, err := NewEncryptor(ek.Bytes(), nil)
	if err != nil {
		t.Fatalf("failed to create encryptor: %v", err)
	}

	lic := testLicense()
	if err := enc.EncryptLicense(lic); err != nil {
		t.Fatalf("encryption failed: %v", err)
	}

	if lic.CryptoVersion != 1 {
		t.Errorf("CryptoVersion: got %d, want 1", lic.CryptoVersion)
	}
}

func TestMLKEMCiphertextSize(t *testing.T) {
	_, ek := generateMLKEMKeys(t)

	enc, err := NewEncryptor(ek.Bytes(), nil)
	if err != nil {
		t.Fatalf("failed to create encryptor: %v", err)
	}

	lic := testLicense()
	if err := enc.EncryptLicense(lic); err != nil {
		t.Fatalf("encryption failed: %v", err)
	}

	kemCiphertext, err := base64.StdEncoding.DecodeString(lic.EncryptedKey)
	if err != nil {
		t.Fatalf("failed to decode EncryptedKey: %v", err)
	}

	if len(kemCiphertext) != 1088 {
		t.Errorf("ML-KEM-768 ciphertext size: got %d, want 1088", len(kemCiphertext))
	}
}

func TestMLKEMEncapKeySize(t *testing.T) {
	_, ek := generateMLKEMKeys(t)
	if len(ek.Bytes()) != 1184 {
		t.Errorf("ML-KEM-768 encapsulation key size: got %d, want 1184", len(ek.Bytes()))
	}
}

func TestMLKEMSeedSize(t *testing.T) {
	dk, _ := generateMLKEMKeys(t)
	if len(dk.Bytes()) != 64 {
		t.Errorf("ML-KEM-768 seed size: got %d, want 64", len(dk.Bytes()))
	}
}

func TestMLKEMSharedKeySize(t *testing.T) {
	_, ek := generateMLKEMKeys(t)
	ss, _ := ek.Encapsulate()
	if len(ss) != 32 {
		t.Errorf("ML-KEM-768 shared key size: got %d, want 32", len(ss))
	}
}

func TestMLKEMDifferentKeypairsCannotDecrypt(t *testing.T) {
	_, ek1 := generateMLKEMKeys(t)
	dk2, _ := generateMLKEMKeys(t)

	encEnc, err := NewEncryptor(ek1.Bytes(), nil)
	if err != nil {
		t.Fatalf("failed to create encryptor: %v", err)
	}

	lic := testLicense()
	if err := encEnc.EncryptLicense(lic); err != nil {
		t.Fatalf("encryption failed: %v", err)
	}

	decEnc, err := NewEncryptor(nil, dk2.Bytes())
	if err != nil {
		t.Fatalf("failed to create decryptor: %v", err)
	}

	err = decEnc.DecryptLicense(lic)
	if err == nil {
		t.Fatal("decryption should have failed with wrong key")
	}
}

func TestMLKEMTamperedCiphertextFails(t *testing.T) {
	dk, ek := generateMLKEMKeys(t)

	enc, err := NewEncryptor(ek.Bytes(), dk.Bytes())
	if err != nil {
		t.Fatalf("failed to create encryptor: %v", err)
	}

	lic := testLicense()
	if err := enc.EncryptLicense(lic); err != nil {
		t.Fatalf("encryption failed: %v", err)
	}

	kemCT := decodeB64(t, lic.EncryptedKey)
	kemCT[0] ^= 0xFF
	lic.EncryptedKey = base64.StdEncoding.EncodeToString(kemCT)

	err = enc.DecryptLicense(lic)
	if err == nil {
		t.Fatal("decryption should have failed with tampered KEM ciphertext")
	}
}

func TestMLKEMTamperedEncryptedDataFails(t *testing.T) {
	dk, ek := generateMLKEMKeys(t)

	enc, err := NewEncryptor(ek.Bytes(), dk.Bytes())
	if err != nil {
		t.Fatalf("failed to create encryptor: %v", err)
	}

	lic := testLicense()
	if err := enc.EncryptLicense(lic); err != nil {
		t.Fatalf("encryption failed: %v", err)
	}

	encData := decodeB64(t, lic.EncryptedData)
	encData[len(encData)-1] ^= 0xFF
	lic.EncryptedData = base64.StdEncoding.EncodeToString(encData)

	err = enc.DecryptLicense(lic)
	if err == nil {
		t.Fatal("decryption should have failed with tampered AES-GCM data")
	}
}

func TestMLKEMEncryptionNonDeterministic(t *testing.T) {
	_, ek := generateMLKEMKeys(t)

	enc, err := NewEncryptor(ek.Bytes(), nil)
	if err != nil {
		t.Fatalf("failed to create encryptor: %v", err)
	}

	lic1 := testLicense()
	lic2 := testLicense()

	if err := enc.EncryptLicense(lic1); err != nil {
		t.Fatalf("first encryption failed: %v", err)
	}
	if err := enc.EncryptLicense(lic2); err != nil {
		t.Fatalf("second encryption failed: %v", err)
	}

	if lic1.EncryptedKey == lic2.EncryptedKey {
		t.Error("two encryptions of same data produced identical KEM ciphertexts")
	}
	if lic1.EncryptedData == lic2.EncryptedData {
		t.Error("two encryptions of same data produced identical AES ciphertexts")
	}
}

func TestLegacyX25519DecryptionStillWorks(t *testing.T) {
	var recipientPriv [32]byte
	if _, err := io.ReadFull(rand.Reader, recipientPriv[:]); err != nil {
		t.Fatalf("failed to generate X25519 private key: %v", err)
	}
	recipientPub, err := curve25519.X25519(recipientPriv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatalf("failed to compute X25519 public key: %v", err)
	}

	lic := testLicense()

	var ephemeralPriv [32]byte
	if _, err := io.ReadFull(rand.Reader, ephemeralPriv[:]); err != nil {
		t.Fatalf("failed to generate ephemeral key: %v", err)
	}
	ephemeralPub, err := curve25519.X25519(ephemeralPriv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatalf("failed to compute ephemeral public key: %v", err)
	}

	sharedSecret, err := curve25519.X25519(ephemeralPriv[:], recipientPub)
	if err != nil {
		t.Fatalf("failed to compute shared secret: %v", err)
	}

	aesKey, err := deriveAESKey(sharedSecret, ephemeralPub)
	if err != nil {
		t.Fatalf("failed to derive AES key: %v", err)
	}

	encryptedData, err := encryptAES(aesKey, licenseBytes(t, lic))
	if err != nil {
		t.Fatalf("failed to encrypt: %v", err)
	}

	lic.EncryptedKey = base64.StdEncoding.EncodeToString(ephemeralPub)
	lic.EncryptedData = base64.StdEncoding.EncodeToString(encryptedData)
	lic.CryptoVersion = 0

	var pubArr, privArr [32]byte
	copy(pubArr[:], recipientPub)
	copy(privArr[:], recipientPriv[:])
	legacyEnc := NewLegacyEncryptor(pubArr, privArr)

	if err := legacyEnc.DecryptLicense(lic); err != nil {
		t.Fatalf("legacy decryption failed: %v", err)
	}

	if lic.Key != "test-20260303-abc123" {
		t.Errorf("decrypted key mismatch: got %s", lic.Key)
	}
}

func TestDeriveAESKeyConsistency(t *testing.T) {
	secret := []byte("test-shared-secret-32-bytes-long")
	salt := []byte("test-salt-value")

	key1, err := deriveAESKey(secret, salt)
	if err != nil {
		t.Fatalf("first derivation failed: %v", err)
	}

	key2, err := deriveAESKey(secret, salt)
	if err != nil {
		t.Fatalf("second derivation failed: %v", err)
	}

	if string(key1) != string(key2) {
		t.Error("same inputs produced different AES keys")
	}

	if len(key1) != 32 {
		t.Errorf("AES key size: got %d, want 32", len(key1))
	}
}

func TestMLKEMSeedReproducesKey(t *testing.T) {
	dk, _ := generateMLKEMKeys(t)
	seed := dk.Bytes()

	dk2, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		t.Fatalf("failed to recreate key from seed: %v", err)
	}

	ek1Bytes := dk.EncapsulationKey().Bytes()
	ek2Bytes := dk2.EncapsulationKey().Bytes()

	if string(ek1Bytes) != string(ek2Bytes) {
		t.Error("seed did not reproduce same encapsulation key")
	}
}

func TestMLKEMInvalidCiphertextLengthRejected(t *testing.T) {
	dk, _ := generateMLKEMKeys(t)

	enc, err := NewEncryptor(nil, dk.Bytes())
	if err != nil {
		t.Fatalf("failed to create encryptor: %v", err)
	}

	lic := &License{
		EncryptedKey:  base64.StdEncoding.EncodeToString([]byte("too-short")),
		EncryptedData: base64.StdEncoding.EncodeToString([]byte("data")),
		CryptoVersion: 1,
	}

	err = enc.DecryptLicense(lic)
	if err == nil {
		t.Fatal("should reject invalid ciphertext length")
	}
}
