package license

import (
	"crypto/ed25519"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"time"

	"github.com/cloudflare/circl/sign/dilithium/mode3"
)

//go:embed public_key.pem
var embeddedPublicKeyPEM []byte

//go:embed pqc_public_key.pem
var embeddedPQCPublicKeyPEM []byte

type Validator struct {
	publicKey    ed25519.PublicKey
	PQCPublicKey *mode3.PublicKey
}

func NewValidator(publicKeyPath string) (*Validator, error) {
	pemData, err := os.ReadFile(publicKeyPath)
	if err != nil {
		pemData = embeddedPublicKeyPEM
	}

	return newValidatorFromPEM(pemData)
}

func NewValidatorWithPQC(publicKeyPath, pqcPublicKeyPath string) (*Validator, error) {
	v, err := NewValidator(publicKeyPath)
	if err != nil {
		return nil, err
	}

	pqcPemData, err := os.ReadFile(pqcPublicKeyPath)
	if err != nil {
		pqcPemData = embeddedPQCPublicKeyPEM
	}

	pqcKey, err := loadPQCPublicKey(pqcPemData)
	if err != nil {
		return nil, fmt.Errorf("failed to load PQC public key: %w", err)
	}
	v.PQCPublicKey = pqcKey

	return v, nil
}

func NewValidatorFromEmbedded() (*Validator, error) {
	v, err := newValidatorFromPEM(embeddedPublicKeyPEM)
	if err != nil {
		return nil, err
	}

	pqcKey, pqcErr := loadPQCPublicKey(embeddedPQCPublicKeyPEM)
	if pqcErr == nil {
		v.PQCPublicKey = pqcKey
	}

	return v, nil
}

func newValidatorFromPEM(pemData []byte) (*Validator, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}

	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}

	publicKey, ok := pub.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("invalid public key type: expected Ed25519")
	}

	return &Validator{
		publicKey: publicKey,
	}, nil
}

func loadPQCPublicKey(pemData []byte) (*mode3.PublicKey, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PQC PEM block")
	}
	if block.Type != "PQC PUBLIC KEY" {
		return nil, fmt.Errorf("unexpected PEM type: %s", block.Type)
	}
	if len(block.Bytes) != mode3.PublicKeySize {
		return nil, fmt.Errorf("invalid PQC public key size: got %d, want %d", len(block.Bytes), mode3.PublicKeySize)
	}
	var pk mode3.PublicKey
	var buf [mode3.PublicKeySize]byte
	copy(buf[:], block.Bytes)
	pk.Unpack(&buf)
	return &pk, nil
}

func (v *Validator) Validate(license *License) (*ValidationResult, error) {
	if license == nil {
		return nil, fmt.Errorf("license is nil")
	}

	if err := v.verifySignature(license); err != nil {
		return &ValidationResult{
			Valid: false,
			Error: fmt.Sprintf("signature verification failed: %v", err),
		}, nil
	}

	now := time.Now()
	if now.After(license.ValidUntil) {
		return &ValidationResult{
			Valid: false,
			Error: fmt.Sprintf("license expired on %v", license.ValidUntil),
		}, nil
	}

	return &ValidationResult{
		Valid:       true,
		ValidUntil:  license.ValidUntil,
		Features:    license.Features,
		DeviceLimit: license.DeviceLimit,
	}, nil
}

func (v *Validator) verifySignature(license *License) error {
	if license.Signature == "" {
		return fmt.Errorf("license has no signature")
	}

	data, err := json.Marshal(license.toSignable())
	if err != nil {
		return fmt.Errorf("failed to marshal license for verification: %w", err)
	}

	sigBytes, err := base64.StdEncoding.DecodeString(license.Signature)
	if err != nil {
		return fmt.Errorf("failed to decode signature: %w", err)
	}

	if !ed25519.Verify(v.publicKey, data, sigBytes) {
		return fmt.Errorf("Ed25519 signature verification failed")
	}

	if license.PQCSignature != "" && v.PQCPublicKey != nil {
		pqcSigBytes, err := base64.StdEncoding.DecodeString(license.PQCSignature)
		if err != nil {
			return fmt.Errorf("failed to decode PQC signature: %w", err)
		}
		if !mode3.Verify(v.PQCPublicKey, data, pqcSigBytes) {
			return fmt.Errorf("ML-DSA-65 signature verification failed")
		}
	}

	return nil
}
