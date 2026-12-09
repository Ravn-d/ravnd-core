package license

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

type Encryptor struct {
	encapKey      *mlkem.EncapsulationKey768
	decapKey      *mlkem.DecapsulationKey768
	legacyPubKey  []byte
	legacyPrivKey []byte
}

func NewEncryptor(encapKeyBytes []byte, decapKeySeed []byte) (*Encryptor, error) {
	e := &Encryptor{}
	if encapKeyBytes != nil {
		ek, err := mlkem.NewEncapsulationKey768(encapKeyBytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse encapsulation key: %w", err)
		}
		e.encapKey = ek
	}
	if decapKeySeed != nil {
		dk, err := mlkem.NewDecapsulationKey768(decapKeySeed)
		if err != nil {
			return nil, fmt.Errorf("failed to create decapsulation key: %w", err)
		}
		e.decapKey = dk
		if e.encapKey == nil {
			e.encapKey = dk.EncapsulationKey()
		}
	}
	return e, nil
}

func NewLegacyEncryptor(publicKey, privateKey [32]byte) *Encryptor {
	return &Encryptor{
		legacyPubKey:  publicKey[:],
		legacyPrivKey: privateKey[:],
	}
}

func (e *Encryptor) EncryptLicense(license *License) error {
	sharedKey, kemCiphertext := e.encapKey.Encapsulate()

	aesKey, err := deriveAESKey(sharedKey, kemCiphertext)
	if err != nil {
		return fmt.Errorf("failed to derive AES key: %w", err)
	}

	plaintext, err := license.toBytes()
	if err != nil {
		return err
	}

	encryptedData, err := encryptAES(aesKey, plaintext)
	if err != nil {
		return fmt.Errorf("failed to encrypt license data: %w", err)
	}

	license.EncryptedKey = base64.StdEncoding.EncodeToString(kemCiphertext)
	license.EncryptedData = base64.StdEncoding.EncodeToString(encryptedData)
	license.CryptoVersion = 1

	return nil
}

func (e *Encryptor) DecryptLicense(license *License) error {
	keyBytes, err := base64.StdEncoding.DecodeString(license.EncryptedKey)
	if err != nil {
		return fmt.Errorf("failed to decode encrypted key: %w", err)
	}

	if license.CryptoVersion == 0 {
		return e.decryptLegacy(license, keyBytes)
	}

	if e.decapKey == nil {
		return fmt.Errorf("no decapsulation key available")
	}

	sharedKey, err := e.decapKey.Decapsulate(keyBytes)
	if err != nil {
		return fmt.Errorf("failed to decapsulate: %w", err)
	}

	aesKey, err := deriveAESKey(sharedKey, keyBytes)
	if err != nil {
		return fmt.Errorf("failed to derive AES key: %w", err)
	}

	encryptedData, err := base64.StdEncoding.DecodeString(license.EncryptedData)
	if err != nil {
		return fmt.Errorf("failed to decode encrypted data: %w", err)
	}

	decryptedData, err := decryptAES(aesKey, encryptedData)
	if err != nil {
		return fmt.Errorf("failed to decrypt license data: %w", err)
	}

	return license.fromBytes(decryptedData)
}

func (e *Encryptor) decryptLegacy(license *License, ephemeralPublic []byte) error {
	if len(e.legacyPrivKey) == 0 {
		return fmt.Errorf("no legacy private key available for v0 license")
	}

	sharedSecret, err := curve25519.X25519(e.legacyPrivKey, ephemeralPublic)
	if err != nil {
		return fmt.Errorf("failed to compute shared secret: %w", err)
	}

	aesKey, err := deriveAESKey(sharedSecret, ephemeralPublic)
	if err != nil {
		return fmt.Errorf("failed to derive AES key: %w", err)
	}

	encryptedData, err := base64.StdEncoding.DecodeString(license.EncryptedData)
	if err != nil {
		return fmt.Errorf("failed to decode encrypted data: %w", err)
	}

	decryptedData, err := decryptAES(aesKey, encryptedData)
	if err != nil {
		return fmt.Errorf("failed to decrypt license data: %w", err)
	}

	return license.fromBytes(decryptedData)
}

func deriveAESKey(sharedSecret, salt []byte) ([]byte, error) {
	hkdfReader := hkdf.New(sha256.New, sharedSecret, salt, []byte("ravnd-license-encryption"))
	aesKey := make([]byte, 32)
	if _, err := io.ReadFull(hkdfReader, aesKey); err != nil {
		return nil, fmt.Errorf("derive AES key: %w", err)
	}
	return aesKey, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}
	return gcm, nil
}

func openGCM(gcm cipher.AEAD, data []byte) ([]byte, error) {
	if len(data) < gcm.NonceSize() {
		return nil, errors.New("malformed ciphertext: too short")
	}
	nonce := data[:gcm.NonceSize()]
	plaintext, err := gcm.Open(nil, nonce, data[gcm.NonceSize():], nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}
	return plaintext, nil
}

func encryptAES(key, data []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	return gcm.Seal(nonce, nonce, data, nil), nil
}

func decryptAES(key, data []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	return openGCM(gcm, data)
}
