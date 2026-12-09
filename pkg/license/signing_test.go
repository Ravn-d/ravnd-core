package license

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/dilithium/mode3"
)

func generateTestKeys(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey, *mode3.PrivateKey, *mode3.PublicKey) {
	t.Helper()
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate Ed25519 key: %v", err)
	}
	pqcPub, pqcPriv, err := mode3.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ML-DSA-65 key: %v", err)
	}
	return edPriv, edPub, pqcPriv, pqcPub
}

func TestGeneratorProducesBothSignatures(t *testing.T) {
	edPriv, _, pqcPriv, _ := generateTestKeys(t)

	gen := NewGenerator(edPriv, pqcPriv)
	if err := gen.LoadTemplates(""); err != nil {
		t.Fatalf("failed to load templates: %v", err)
	}

	lic, err := gen.GenerateLicense(GenerationParams{
		Type:        "standard",
		Customer:    "Test",
		Email:       "test@test.com",
		ValidDays:   365,
		DeviceLimit: 10,
	})
	if err != nil {
		t.Fatalf("failed to generate license: %v", err)
	}

	if lic.Signature == "" {
		t.Error("Ed25519 signature is empty")
	}
	if lic.PQCSignature == "" {
		t.Error("ML-DSA-65 PQC signature is empty")
	}
}

func TestGeneratorEd25519SignatureValid(t *testing.T) {
	edPriv, edPub, pqcPriv, _ := generateTestKeys(t)

	gen := NewGenerator(edPriv, pqcPriv)
	loadTemplates(t, gen)

	lic := generateLicense(t, gen, GenerationParams{
		Type: "standard", Customer: "Test", Email: "t@t.com", ValidDays: 365, DeviceLimit: 10,
	})

	data := marshalJSON(t, lic.toSignable())
	sigBytes := decodeB64(t, lic.Signature)

	if !ed25519.Verify(edPub, data, sigBytes) {
		t.Error("Ed25519 signature verification failed")
	}
}

func TestGeneratorPQCSignatureValid(t *testing.T) {
	edPriv, _, pqcPriv, pqcPub := generateTestKeys(t)

	gen := NewGenerator(edPriv, pqcPriv)
	loadTemplates(t, gen)

	lic := generateLicense(t, gen, GenerationParams{
		Type: "standard", Customer: "Test", Email: "t@t.com", ValidDays: 365, DeviceLimit: 10,
	})

	data := marshalJSON(t, lic.toSignable())
	pqcSigBytes := decodeB64(t, lic.PQCSignature)

	if !mode3.Verify(pqcPub, data, pqcSigBytes) {
		t.Error("ML-DSA-65 signature verification failed")
	}
}

func TestMLDSASignatureSize(t *testing.T) {
	edPriv, _, pqcPriv, _ := generateTestKeys(t)

	gen := NewGenerator(edPriv, pqcPriv)
	loadTemplates(t, gen)

	lic := generateLicense(t, gen, GenerationParams{
		Type: "standard", Customer: "Test", Email: "t@t.com", ValidDays: 365, DeviceLimit: 10,
	})

	pqcSigBytes := decodeB64(t, lic.PQCSignature)
	if len(pqcSigBytes) != mode3.SignatureSize {
		t.Errorf("ML-DSA-65 signature size: got %d, want %d", len(pqcSigBytes), mode3.SignatureSize)
	}
}

func TestMLDSAKeySize(t *testing.T) {
	_, _, pqcPriv, pqcPub := generateTestKeys(t)

	pubBytes := pqcPub.Bytes()
	privBytes := pqcPriv.Bytes()

	if len(pubBytes) != mode3.PublicKeySize {
		t.Errorf("ML-DSA-65 public key size: got %d, want %d", len(pubBytes), mode3.PublicKeySize)
	}
	if len(privBytes) != mode3.PrivateKeySize {
		t.Errorf("ML-DSA-65 private key size: got %d, want %d", len(privBytes), mode3.PrivateKeySize)
	}
}

func TestGeneratorDifferentLicensesDifferentSignatures(t *testing.T) {
	edPriv, _, pqcPriv, _ := generateTestKeys(t)

	gen := NewGenerator(edPriv, pqcPriv)
	loadTemplates(t, gen)

	lic1 := generateLicense(t, gen, GenerationParams{
		Type: "standard", Customer: "Alice", Email: "a@a.com", ValidDays: 365, DeviceLimit: 10,
	})
	lic2 := generateLicense(t, gen, GenerationParams{
		Type: "standard", Customer: "Bob", Email: "b@b.com", ValidDays: 365, DeviceLimit: 10,
	})

	if lic1.Signature == lic2.Signature {
		t.Error("different licenses produced same Ed25519 signature")
	}
	if lic1.PQCSignature == lic2.PQCSignature {
		t.Error("different licenses produced same ML-DSA-65 signature")
	}
}

func TestGeneratorWithoutPQCKeyProducesOnlyEd25519(t *testing.T) {
	edPriv, _, _, _ := generateTestKeys(t)

	gen := NewGenerator(edPriv, nil)
	loadTemplates(t, gen)

	lic := generateLicense(t, gen, GenerationParams{
		Type: "standard", Customer: "Test", Email: "t@t.com", ValidDays: 365, DeviceLimit: 10,
	})

	if lic.Signature == "" {
		t.Error("Ed25519 signature should be present")
	}
	if lic.PQCSignature != "" {
		t.Error("PQC signature should be empty when no PQC key provided")
	}
}

func TestValidatorVerifiesHybridSignature(t *testing.T) {
	edPriv, edPub, pqcPriv, pqcPub := generateTestKeys(t)

	gen := NewGenerator(edPriv, pqcPriv)
	loadTemplates(t, gen)

	lic := generateLicense(t, gen, GenerationParams{
		Type: "standard", Customer: "Test", Email: "t@t.com", ValidDays: 365, DeviceLimit: 10,
	})

	v := &Validator{publicKey: edPub, PQCPublicKey: pqcPub}
	result, err := v.Validate(lic)
	if err != nil {
		t.Fatalf("validation error: %v", err)
	}
	if !result.Valid {
		t.Errorf("hybrid signature should be valid: %s", result.Error)
	}
}

func TestValidatorRejectsCorruptedEd25519Signature(t *testing.T) {
	edPriv, edPub, pqcPriv, pqcPub := generateTestKeys(t)

	gen := NewGenerator(edPriv, pqcPriv)
	loadTemplates(t, gen)

	lic := generateLicense(t, gen, GenerationParams{
		Type: "standard", Customer: "Test", Email: "t@t.com", ValidDays: 365, DeviceLimit: 10,
	})

	sigBytes := decodeB64(t, lic.Signature)
	sigBytes[0] ^= 0xFF
	lic.Signature = base64.StdEncoding.EncodeToString(sigBytes)

	v := &Validator{publicKey: edPub, PQCPublicKey: pqcPub}
	result := validate(t, v, lic)
	if result.Valid {
		t.Error("should reject corrupted Ed25519 signature")
	}
}

func TestValidatorRejectsCorruptedPQCSignature(t *testing.T) {
	edPriv, edPub, pqcPriv, pqcPub := generateTestKeys(t)

	gen := NewGenerator(edPriv, pqcPriv)
	loadTemplates(t, gen)

	lic := generateLicense(t, gen, GenerationParams{
		Type: "standard", Customer: "Test", Email: "t@t.com", ValidDays: 365, DeviceLimit: 10,
	})

	pqcSigBytes := decodeB64(t, lic.PQCSignature)
	pqcSigBytes[0] ^= 0xFF
	lic.PQCSignature = base64.StdEncoding.EncodeToString(pqcSigBytes)

	v := &Validator{publicKey: edPub, PQCPublicKey: pqcPub}
	result := validate(t, v, lic)
	if result.Valid {
		t.Error("should reject corrupted ML-DSA-65 signature")
	}
}

func TestValidatorAcceptsLegacyEd25519Only(t *testing.T) {
	edPriv, edPub, _, pqcPub := generateTestKeys(t)

	gen := NewGenerator(edPriv, nil)
	loadTemplates(t, gen)

	lic := generateLicense(t, gen, GenerationParams{
		Type: "standard", Customer: "Test", Email: "t@t.com", ValidDays: 365, DeviceLimit: 10,
	})

	v := &Validator{publicKey: edPub, PQCPublicKey: pqcPub}
	result, err := v.Validate(lic)
	if err != nil {
		t.Fatalf("validation error: %v", err)
	}
	if !result.Valid {
		t.Errorf("legacy Ed25519-only license should be valid: %s", result.Error)
	}
}

func TestValidatorWithoutPQCKeyAcceptsHybridLicense(t *testing.T) {
	edPriv, edPub, pqcPriv, _ := generateTestKeys(t)

	gen := NewGenerator(edPriv, pqcPriv)
	loadTemplates(t, gen)

	lic := generateLicense(t, gen, GenerationParams{
		Type: "standard", Customer: "Test", Email: "t@t.com", ValidDays: 365, DeviceLimit: 10,
	})

	v := &Validator{publicKey: edPub}
	result, err := v.Validate(lic)
	if err != nil {
		t.Fatalf("validation error: %v", err)
	}
	if !result.Valid {
		t.Errorf("hybrid license should pass with Ed25519-only validator: %s", result.Error)
	}
}

func TestValidatorRejectsExpiredLicense(t *testing.T) {
	edPriv, edPub, pqcPriv, pqcPub := generateTestKeys(t)

	gen := NewGenerator(edPriv, pqcPriv)
	loadTemplates(t, gen)

	lic := generateLicense(t, gen, GenerationParams{
		Type: "standard", Customer: "Test", Email: "t@t.com", ValidDays: 365, DeviceLimit: 10,
	})
	lic.ValidUntil = time.Now().Add(-24 * time.Hour)

	data := marshalJSON(t, lic.toSignable())
	sig := ed25519.Sign(edPriv, data)
	lic.Signature = base64.StdEncoding.EncodeToString(sig)
	pqcSig := make([]byte, mode3.SignatureSize)
	mode3.SignTo(pqcPriv, data, pqcSig)
	lic.PQCSignature = base64.StdEncoding.EncodeToString(pqcSig)

	v := &Validator{publicKey: edPub, PQCPublicKey: pqcPub}
	result := validate(t, v, lic)
	if result.Valid {
		t.Error("expired license should not be valid")
	}
}

func TestValidatorRejectsNoSignature(t *testing.T) {
	_, edPub, _, pqcPub := generateTestKeys(t)

	lic := testLicense()
	v := &Validator{publicKey: edPub, PQCPublicKey: pqcPub}
	result := validate(t, v, lic)
	if result.Valid {
		t.Error("license without signature should not be valid")
	}
}

func TestHybridBothComponentsMustIndependentlyVerify(t *testing.T) {
	edPriv1, _, pqcPriv1, _ := generateTestKeys(t)
	_, edPub2, _, pqcPub2 := generateTestKeys(t)

	gen := NewGenerator(edPriv1, pqcPriv1)
	loadTemplates(t, gen)

	lic := generateLicense(t, gen, GenerationParams{
		Type: "standard", Customer: "Test", Email: "t@t.com", ValidDays: 365, DeviceLimit: 10,
	})

	v := &Validator{publicKey: edPub2, PQCPublicKey: pqcPub2}
	result := validate(t, v, lic)
	if result.Valid {
		t.Error("license signed with different keys should fail validation")
	}
}
